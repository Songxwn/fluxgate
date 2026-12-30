#![cfg_attr(windows, windows_subsystem = "windows")]

mod appearance;
mod batch;
mod pairs;
mod remote;
mod rules;
mod sessions;
mod shell;

use appearance::{accent, blue, card, danger, rgb, violet, warn, with_alpha, Preferences};
use batch::{Batch, Change};
use eframe::egui::{self, Color32, RichText, Stroke, Ui};
use pairs::{build_pair, find_pairs, PairForm};
use remote::{Auth, Connection, Mode, Request};
use rules::{Rule, System};
use sessions::{Profile, Sessions, TABLES};
use shell::{ExecOutcome, Shell};

#[cfg(test)]
mod tests {
    use super::*;

    fn loaded_desk() -> Desk {
        let mut desk = Desk::new(Sessions::default(), Preferences::default());
        let (chains, rows) = rules::parse(
            "-P PREROUTING ACCEPT\n-P POSTROUTING ACCEPT\n\
             -A PREROUTING -p tcp -m tcp --dport 443 -j DNAT --to-destination 10.0.0.2:8443\n\
             -A POSTROUTING -s 10.0.0.0/24 -o eth0 -j SNAT --to-source 198.51.100.10\n",
        )
        .unwrap();
        desk.chains = chains;
        desk.rows = rows;
        desk.loaded = true;
        desk
    }

    const READ_LISTING: &str = "Chain PREROUTING (policy ACCEPT 1 packets, 60 bytes)\n\
num   pkts bytes target     prot opt in     out     source               destination\n\
1        3   180 DNAT       tcp  --  eth0   *       103.236.56.202/32    122.9.62.176/32      tcp dpt:51001 to:172.29.10.246:2307\n\
\n\
Chain POSTROUTING (policy ACCEPT 0 packets, 0 bytes)\n\
num   pkts bytes target     prot opt in     out     source               destination\n\
1        2   120 SNAT       tcp  --  *      eth0    103.236.56.202/32    172.29.10.246/32     tcp dpt:2307 to:192.168.252.114\n";

    const READ_SPEC: &str = "-P PREROUTING ACCEPT\n-P POSTROUTING ACCEPT\n\
-A PREROUTING -s 103.236.56.202/32 -d 122.9.62.176/32 -p tcp -m tcp --dport 51001 -j DNAT --to-destination 172.29.10.246:2307\n\
-A POSTROUTING -s 103.236.56.202/32 -d 172.29.10.246/32 -p tcp -m tcp --dport 2307 -j SNAT --to-source 192.168.252.114\n";

    #[test]
    fn reading_runs_view_then_spec_commands_and_builds_stats_and_export() {
        let mut desk = Desk::new(Sessions::default(), Preferences::default());
        desk.conn.host = "203.0.113.10".into();
        desk.conn.user = "ops".into();
        desk.prepare_read();
        let (task, request) = desk.pending.as_ref().expect("read confirmation must be prepared");
        assert_eq!(*task, Task::Read);
        assert_eq!(
            request.commands().to_vec(),
            vec![
                "sudo iptables -t nat -L -vn --line".to_string(),
                "sudo iptables -t nat -S".to_string(),
            ]
        );
        assert_eq!(
            request.preview(),
            "sudo iptables -t nat -L -vn --line\nsudo iptables -t nat -S"
        );
        desk.pending = None;

        let outcome = ExecOutcome {
            outputs: vec![READ_LISTING.into(), READ_SPEC.into()],
        };
        desk.apply_result(Task::Read, Ok(outcome));
        assert!(desk.loaded && !desk.failed, "{}", desk.status);
        assert_eq!(desk.rows.len(), 2);
        assert_eq!(find_pairs(&desk.rows), vec![(0, 1)]);

        let dnat = desk.stats.stat("PREROUTING", 1).expect("DNAT counters");
        assert_eq!((dnat.pkts.as_str(), dnat.bytes.as_str()), ("3", "180"));
        assert_eq!(dnat.input, "eth0");
        assert!(dnat.options.contains("to:172.29.10.246:2307"));
        let snat = desk.stats.stat("POSTROUTING", 1).expect("SNAT counters");
        assert_eq!((snat.pkts.as_str(), snat.output.as_str()), ("2", "eth0"));
        assert!(desk.stats.stat("PREROUTING", 9).is_none());

        let text = desk.export_text();
        assert!(text.contains("sudo iptables -t nat -P PREROUTING ACCEPT"), "{text}");
        assert!(text.contains("sudo iptables -t nat -P POSTROUTING ACCEPT"), "{text}");
        assert!(text.contains("sudo iptables -t nat -A PREROUTING -s 103.236.56.202/32 -d 122.9.62.176/32 -p tcp -m tcp --dport 51001 -j DNAT --to-destination 172.29.10.246:2307"), "{text}");
        assert!(text.contains("sudo iptables -t nat -A POSTROUTING -s 103.236.56.202/32 -d 172.29.10.246/32 -p tcp -m tcp --dport 2307 -j SNAT --to-source 192.168.252.114"), "{text}");
        // Every non-header export line is a direct sudo iptables command.
        for line in text.lines().filter(|line| !line.starts_with('#')) {
            assert!(line.is_empty() || line.starts_with("sudo iptables -t nat "), "{line}");
        }

        // The list renders the paired rule with counters and interfaces, and the export view
        // renders the generated commands.
        let ctx = egui::Context::default();
        desk.prefs.apply(&ctx);
        let _ = ctx.run(egui::RawInput::default(), |ctx| {
            egui::CentralPanel::default().show(ctx, |ui| {
                desk.list_ui(ui, 0.0);
            });
        });
        desk.export_open = true;
        let _ = ctx.run(egui::RawInput::default(), |ctx| {
            egui::CentralPanel::default().show(ctx, |ui| {
                desk.export_ui(ui);
            });
        });
        assert!(desk.export_open, "export view must stay open without user input");
    }

    #[test]
    fn staged_edits_build_direct_sudo_commands() {
        let mut desk = loaded_desk();
        desk.conn.host = "example.org".into();
        desk.conn.user = "ops".into();
        let mut edited = desk.rows[0].clone();
        edited.dport = "8443".into();
        edited.to = "10.0.0.3:9443".into();
        assert!(desk.batch.queue_edit(desk.rows[0].clone(), edited).unwrap());
        assert!(desk.batch.toggle_delete(&desk.rows[1]).unwrap());
        let commands = desk.batch.sudo_commands("nat").unwrap();
        assert_eq!(commands.len(), 2);
        assert!(commands.iter().all(|c| c.starts_with("sudo iptables -t nat ")));
        let request = desk.conn.request(commands).unwrap();
        assert_eq!(request.preview().lines().count(), 2);
        assert!(request.preview().contains("sudo iptables -t nat -R PREROUTING 1 "));
        assert!(request.preview().contains("sudo iptables -t nat -D POSTROUTING -s 10.0.0.0/24 -o eth0 -j SNAT"));
        assert!(request.preview().contains("--to-source 198.51.100.10"));
        for forbidden in ["sudo -n", "/bin/sh", "<<", "sha256sum", "printf", "stty"] {
            assert!(!request.command().contains(forbidden), "{forbidden}");
        }
        // Staging alone never produces an executable request until the user confirms.
        assert!(desk.pending.is_none());
    }

    #[test]
    fn opening_an_edited_rule_prefills_the_pending_version() {
        let mut desk = loaded_desk();
        let mut edited = desk.rows[0].clone();
        edited.to = "10.0.0.9:9443".into();
        desk.batch.queue_edit(desk.rows[0].clone(), edited).unwrap();
        let original = desk.rows[0].clone();
        desk.open_edit(&original);
        let draft = desk.draft.as_ref().unwrap();
        assert_eq!(draft.rule.to, "10.0.0.9:9443");
        assert_eq!(draft.original.as_ref().unwrap().to, "10.0.0.2:8443");
        // Opening the editor must not drop the staged replacement if the user backs out.
        assert_eq!(desk.batch.replace_count(), 1);
    }

    #[test]
    fn queueing_from_the_editor_never_executes_and_keeps_the_list_clean_on_error() {
        let mut desk = loaded_desk();
        let mut rule = Rule::new("SNAT");
        rule.to = "203.0.113.7".into();
        assert!(desk.queue_draft(Draft {
            rule: rule.clone(),
            original: None,
        }));
        assert_eq!(desk.batch.add_count(), 1);
        assert!(desk.pending.is_none() && desk.exec_task.is_none());
        let mut bad = rule;
        bad.to = "300.1.1.1".into();
        assert!(!desk.queue_draft(Draft {
            rule: bad,
            original: None,
        }));
        assert!(!desk.error.is_empty());
        assert_eq!(desk.batch.add_count(), 1);
    }

    #[test]
    fn pair_rows_open_edit_stage_both_sides_and_render() {
        let ctx = egui::Context::default();
        let mut desk = Desk::new(Sessions::default(), Preferences::default());
        let sample = "-P PREROUTING ACCEPT\n-P POSTROUTING ACCEPT\n\
-A PREROUTING -s 103.236.56.202/32 -d 122.9.62.176/32 -p tcp -m tcp --dport 51001 -j DNAT --to-destination 172.29.10.246:2307\n\
-A POSTROUTING -s 103.236.56.202/32 -d 172.29.10.246/32 -p tcp -m tcp --dport 2307 -j SNAT --to-source 192.168.252.114\n";
        let (chains, rows) = rules::parse(sample).unwrap();
        desk.chains = chains;
        desk.rows = rows;
        desk.loaded = true;
        assert_eq!(find_pairs(&desk.rows), vec![(0, 1)]);
        desk.prefs.apply(&ctx);
        // Paired row rendering in the list.
        let _ = ctx.run(egui::RawInput::default(), |ctx| {
            egui::CentralPanel::default().show(ctx, |ui| {
                desk.list_ui(ui, 0.0);
            });
        });
        let dnat = desk.rows[0].clone();
        let snat = desk.rows[1].clone();
        desk.open_pair_edit(&dnat, &snat);
        assert_eq!(desk.pair_draft.as_ref().unwrap().form.int_port, "2307");
        let _ = ctx.run(egui::RawInput::default(), |ctx| {
            egui::CentralPanel::default().show(ctx, |ui| {
                desk.pair_editor_ui(ui);
            });
        });
        // Submitting an unchanged pair is a no-op.
        let unchanged = desk.pair_draft.clone().unwrap();
        assert!(desk.queue_pair_draft(unchanged));
        assert!(desk.batch.is_empty());
        // Editing both ports stages two replacements at once.
        let mut edited = desk.pair_draft.clone().unwrap();
        edited.form.ext_port = "51002".into();
        edited.form.int_port = "2308".into();
        assert!(desk.queue_pair_draft(edited));
        desk.pair_draft = None;
        assert_eq!(desk.batch.replace_count(), 2);
        // The list now renders the pending pair (prefilled from the staged edits).
        let _ = ctx.run(egui::RawInput::default(), |ctx| {
            egui::CentralPanel::default().show(ctx, |ui| {
                desk.list_ui(ui, 0.0);
            });
        });
        // Pair deletion supersedes the staged pair edit, and undo restores an empty queue.
        desk.stage_pair_delete(&dnat, &snat);
        assert_eq!(desk.batch.replace_count(), 0);
        assert_eq!(desk.batch.delete_count(), 2);
        desk.stage_pair_delete(&dnat, &snat);
        assert!(desk.batch.is_empty());
    }

    #[test]
    fn pair_creation_stages_dnat_then_snat_into_the_batch() {
        let mut desk = loaded_desk();
        desk.open_pair_new();
        desk.pair_draft.as_mut().unwrap().form = PairForm {
            src: "103.236.56.202".into(),
            vip: "122.9.62.176".into(),
            proto: "tcp".into(),
            ext_port: "51001".into(),
            internal_ip: "172.29.10.246".into(),
            int_port: "2307".into(),
            snat_to: "192.168.252.114".into(),
            ..Default::default()
        };
        let draft = desk.pair_draft.clone().unwrap();
        assert!(desk.queue_pair_draft(draft));
        assert_eq!(desk.batch.add_count(), 2);
        desk.pair_draft = None;
        desk.conn.host = "203.0.113.10".into();
        desk.conn.user = "ops".into();
        desk.loaded = true;
        desk.stale = false;
        // Only a preview is prepared; nothing is executed until confirmation.
        desk.prepare_batch();
        let (task, request) = desk.pending.as_ref().expect("batch confirmation must be prepared");
        assert_eq!(*task, Task::Write);
        let preview = request.preview();
        assert_eq!(preview.lines().count(), 2);
        assert!(preview.lines().next().unwrap().starts_with("sudo iptables -t nat -A PREROUTING"));
        assert!(preview.lines().nth(1).unwrap().starts_with("sudo iptables -t nat -A POSTROUTING"));
        assert!(preview.lines().all(|line| line.starts_with("sudo iptables ")));
        // Prepare opened the confirmation page in the Rules workspace.
        assert_eq!(desk.workspace, 0);
        // No shell is running, so confirming drops the pending request with a clear message.
        desk.start_pending(&egui::Context::default());
        assert!(desk.pending.is_none());
        assert!(desk.exec_task.is_none());
        assert!(desk.failed);
        assert!(desk.status.contains("交互 Shell 未连接"));
    }

    #[test]
    fn ui_smoke_for_list_editor_confirm_and_shell_idle() {
        let ctx = egui::Context::default();
        let mut desk = loaded_desk();
        for dark in [true, false] {
            for english in [true, false] {
                desk.prefs = Preferences {
                    english,
                    dark,
                    motion: true,
                };
                desk.prefs.apply(&ctx);
                desk.batch.toggle_delete(&desk.rows[0]).unwrap();
                let _ = ctx.run(egui::RawInput::default(), |ctx| {
                    egui::CentralPanel::default().show(ctx, |ui| {
                        desk.list_ui(ui, 0.0);
                    });
                });
                let to_edit = desk.rows[1].clone();
                desk.open_edit(&to_edit);
                let _ = ctx.run(egui::RawInput::default(), |ctx| {
                    egui::CentralPanel::default().show(ctx, |ui| {
                        desk.editor_ui(ui);
                    });
                });
                let _ = ctx.run(egui::RawInput::default(), |ctx| {
                    egui::CentralPanel::default().show(ctx, |ui| {
                        desk.shell_ui(ui, 0.0);
                    });
                });
                desk.draft = None;
                desk.batch.clear();
            }
        }
    }
}

fn app_icon() -> std::sync::Arc<egui::IconData> {
    std::sync::Arc::new(
        eframe::icon_data::from_png_bytes(include_bytes!("../assets/icon.png"))
            .expect("bundled application icon is valid PNG"),
    )
}

fn main() -> eframe::Result {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_app_id("fluxgate")
            .with_icon(app_icon())
            .with_inner_size([1360., 840.])
            .with_min_inner_size([980., 660.]),
        ..Default::default()
    };
    eframe::run_native(
        "FluxGate · SSH iptables NAT Deck",
        options,
        Box::new(|cc| {
            let ctx = &cc.egui_ctx;
            install_fonts(ctx);
            let prefs = Preferences::load();
            prefs.apply(ctx);
            if std::env::args().any(|a| a == "--demo") {
                return Ok(Box::new(demo_desk(prefs)));
            }
            Ok(Box::new(Desk::new(Sessions::load(), prefs)))
        }),
    )
}

fn demo_desk(prefs: Preferences) -> Desk {
    const SPEC: &str = "-P PREROUTING ACCEPT\n-P POSTROUTING ACCEPT\n\
-A PREROUTING -s 103.236.56.202/32 -d 122.9.62.176/32 -p tcp -m tcp --dport 51001 -j DNAT --to-destination 172.29.10.246:2307\n\
-A PREROUTING -s 103.236.56.210/32 -d 122.9.62.176/32 -p tcp -m tcp --dport 51002 -j DNAT --to-destination 172.29.10.247:2308\n\
-A PREROUTING -p tcp -m tcp --dport 8443 -j DNAT --to-destination 10.20.0.11:8443\n\
-A POSTROUTING -s 103.236.56.202/32 -d 172.29.10.246/32 -p tcp -m tcp --dport 2307 -j SNAT --to-source 192.168.252.114\n\
-A POSTROUTING -s 103.236.56.210/32 -d 172.29.10.247/32 -p tcp -m tcp --dport 2308 -j SNAT --to-source 192.168.252.115\n\
-A POSTROUTING -s 10.20.0.0/24 -o eth0 -j SNAT --to-source 203.0.113.10\n\
-A POSTROUTING -j MASQUERADE\n";
    const LISTING: &str = "Chain PREROUTING (policy ACCEPT 138 packets, 9020 bytes)\n\
num   pkts bytes target     prot opt in     out     source               destination\n\
1      120  7200 DNAT       tcp  --  eth0   *       103.236.56.202/32    122.9.62.176/32      tcp dpt:51001 to:172.29.10.246:2307\n\
2       18  1080 DNAT       tcp  --  eth1   *       103.236.56.210/32    122.9.62.176/32      tcp dpt:51002 to:172.29.10.247:2308\n\
3        0     0 DNAT       tcp  --  *      *       0.0.0.0/0            0.0.0.0/0            tcp dpt:8443 to:10.20.0.11:8443\n\
\n\
Chain POSTROUTING (policy ACCEPT 55 packets, 3300 bytes)\n\
num   pkts bytes target     prot opt in     out     source               destination\n\
1      119  7140 SNAT       tcp  --  *      eth0    103.236.56.202/32    172.29.10.246/32     tcp dpt:2307 to:192.168.252.114\n\
2       17  1020 SNAT       tcp  --  *      eth0    103.236.56.210/32    172.29.10.247/32     tcp dpt:2308 to:192.168.252.115\n\
3        9   540 SNAT       all  --  *      eth0    10.20.0.0/24         0.0.0.0/0            to:203.0.113.10\n\
4        0     0 MASQUERADE all  --  *      eth0    0.0.0.0/0            0.0.0.0/0\n";
    let mut desk = Desk::new(Sessions::default(), prefs);
    desk.conn.host = "jms.example.com".into();
    desk.conn.user = "alice".into();
    desk.conn.port = "2222".into();
    desk.conn.auth = Auth::Password;
    desk.apply_result(
        Task::Read,
        Ok(ExecOutcome {
            outputs: vec![LISTING.to_string(), SPEC.to_string()],
        }),
    );
    desk.status = "演示模式：示例规则仅保存在内存中，不会连接任何服务器。".into();
    match std::env::var("FLUXGATE_DEMO_VIEW").as_deref() {
        Ok("export") => desk.export_open = true,
        Ok("shell") => desk.workspace = 1,
        _ => {}
    }
    desk
}

fn install_fonts(ctx: &egui::Context) {
    let mut fonts = egui::FontDefinitions::default();
    fonts.font_data.insert(
        "cn".into(),
        egui::FontData::from_static(include_bytes!("../NotoSansSC-Regular.otf")).into(),
    );
    for list in fonts.families.values_mut() {
        list.push("cn".into());
    }
    ctx.set_fonts(fonts);
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum Task {
    Read,
    Write,
    Save,
}

#[derive(Clone)]
struct Draft {
    rule: Rule,
    original: Option<Rule>,
}

#[derive(Clone)]
struct PairDraft {
    /// Original loaded (DNAT, SNAT) rules when editing; `None` creates a new pair.
    original: Option<(Rule, Rule)>,
    form: PairForm,
}

struct Desk {
    sessions: Sessions,
    prefs: Preferences,
    save_error: bool,
    conn: Connection,
    table: &'static str,
    workspace: usize,
    system: Option<System>,
    chains: Vec<String>,
    rows: Vec<Rule>,
    /// Counters and raw option text from the `-L -vn --line` view, matched to rules by chain+number.
    stats: rules::Listing,
    /// Raw `iptables -S` dump used for exporting configuration commands.
    dump: String,
    export_open: bool,
    search: String,
    filter_target: u8,
    filter_chain: String,
    filter_proto: String,
    draft: Option<Draft>,
    pair_draft: Option<PairDraft>,
    batch: Batch,
    error: String,
    pending: Option<(Task, Request)>,
    /// The confirmed command currently running inside the interactive shell session.
    exec_task: Option<Task>,
    status: String,
    loaded: bool,
    stale: bool,
    failed: bool,
    view_seen: u8,
    view_start: f32,
    terminal: Option<Shell>,
}

impl Desk {
    fn new(sessions: Sessions, prefs: Preferences) -> Self {
        let status = prefs
            .t(
                "填写连接信息，点击「连接 SSH」在交互 Shell 中完成登录；之后所有规则命令都在该 Shell 窗口内执行。",
                "Enter connection details, click Connect SSH and log in inside the interactive Shell; all rule commands then run in that Shell window.",
            )
            .to_owned();
        Self {
            sessions,
            prefs,
            save_error: false,
            conn: Connection {
                port: "22".into(),
                ..Default::default()
            },
            table: "nat",
            workspace: 0,
            system: None,
            chains: Vec::new(),
            rows: Vec::new(),
            stats: rules::Listing::default(),
            dump: String::new(),
            export_open: false,
            search: String::new(),
            filter_target: 0,
            filter_chain: String::new(),
            filter_proto: String::new(),
            draft: None,
            pair_draft: None,
            batch: Batch::default(),
            error: String::new(),
            pending: None,
            exec_task: None,
            status,
            loaded: false,
            stale: false,
            failed: false,
            view_seen: u8::MAX,
            view_start: 0.0,
            terminal: None,
        }
    }
}

fn primary(ui: &mut Ui, label: &str) -> bool {
    appearance::primary_button(ui, true, label)
}

fn field(ui: &mut Ui, label: &str, value: &mut String, hint: &str) {
    ui.label(label);
    ui.add(
        egui::TextEdit::singleline(value)
            .hint_text(hint)
            .desired_width(236.),
    );
    ui.end_row();
}

/// One label + text field cell for multi-column grids; the caller ends the row.
fn field_cell(ui: &mut Ui, label: &str, value: &mut String, hint: &str, width: f32) {
    ui.label(label);
    ui.add(
        egui::TextEdit::singleline(value)
            .hint_text(hint)
            .desired_width(width),
    );
}

fn badge(ui: &mut Ui, text: &str, color: Color32) {
    egui::Frame::new()
        .fill(with_alpha(color, 0.14))
        .stroke(Stroke::new(1.0_f32, with_alpha(color, 0.38)))
        .corner_radius(6)
        .inner_margin(egui::Margin::symmetric(6, 2))
        .show(ui, |ui| {
            ui.label(RichText::new(text).color(color).strong().size(12.5));
        });
}

fn pill(ui: &mut Ui, text: String, color: Color32) {
    egui::Frame::new()
        .fill(with_alpha(color, 0.10))
        .corner_radius(9)
        .inner_margin(egui::Margin::symmetric(8, 3))
        .show(ui, |ui| {
            ui.label(RichText::new(text).color(color).size(12.5));
        });
}

fn short(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        return text.to_owned();
    }
    let mut out: String = text.chars().take(max.saturating_sub(1)).collect();
    out.push('…');
    out
}

fn mix(a: Color32, b: Color32, t: f32) -> Color32 {
    let t = t.clamp(0.0, 1.0);
    let c = |x: u8, y: u8| (x as f32 * (1.0 - t) + y as f32 * t).round() as u8;
    Color32::from_rgb(c(a.r(), b.r()), c(a.g(), b.g()), c(a.b(), b.b()))
}

fn endpoint(addr: &str, port: &str) -> String {
    let mut text = if addr.is_empty() {
        "*".to_owned()
    } else {
        // `iptables -S` prints single-host addresses as /32; keep the table compact.
        addr.strip_suffix("/32").unwrap_or(addr).to_owned()
    };
    if !port.is_empty() {
        text.push(':');
        text.push_str(port);
    }
    text
}

/// Interface pair shown like iptables -L: `in / out` with `*` for any.
fn interfaces(input: &str, output: &str) -> String {
    let input = if input.is_empty() { "*" } else { input };
    let output = if output.is_empty() { "*" } else { output };
    format!("{input} / {output}")
}

/// One "packets / bytes" cell from `iptables -L -vn --line`, with the raw view as tooltip.
fn statistic(ui: &mut Ui, stat: Option<&rules::RowStat>) {
    match stat {
        Some(s) => {
            let text = format!("{} / {}", s.pkts, s.bytes);
            let mut hover = format!(
                "pkts {} · bytes {}\nprot {} · opt {}\nin {} · out {}\n{} → {}",
                s.pkts, s.bytes, s.proto, s.opt, s.input, s.output, s.source, s.destination
            );
            if !s.options.is_empty() {
                hover.push('\n');
                hover.push_str(&s.options);
            }
            ui.add(
                egui::Label::new(RichText::new(text).monospace())
                    .wrap_mode(egui::TextWrapMode::Extend),
            )
            .on_hover_text(hover);
        }
        None => {
            ui.weak("—");
        }
    }
}

fn sanitize_file_part(text: &str) -> String {
    let cleaned: String = text
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .collect();
    if cleaned.trim_matches('_').is_empty() {
        "host".into()
    } else {
        cleaned
    }
}

fn target_color(ui: &Ui, target: &str) -> Color32 {
    match target {
        "SNAT" => accent(ui),
        "DNAT" => blue(ui),
        "MASQUERADE" => violet(ui),
        "RETURN" | "ACCEPT" | "DROP" => warn(ui),
        _ => ui.visuals().text_color(),
    }
}

impl Desk {
    fn anim_time(&self, ctx: &egui::Context) -> f32 {
        if self.prefs.motion {
            ctx.input(|i| i.time) as f32
        } else {
            0.0
        }
    }

    fn view_tag(&self) -> u8 {
        if self.workspace == 1 {
            7
        } else if self.pending.is_some() {
            2
        } else if self.draft.is_some() || self.pair_draft.is_some() {
            5
        } else if self.export_open {
            8
        } else {
            6
        }
    }

    fn clear_rules(&mut self) {
        self.system = None;
        self.loaded = false;
        self.stale = false;
        self.chains.clear();
        self.rows.clear();
        self.stats = rules::Listing::default();
        self.dump.clear();
        self.export_open = false;
        self.draft = None;
        self.pair_draft = None;
        self.batch.clear();
        self.error.clear();
        self.filter_chain.clear();
        self.filter_proto.clear();
        self.filter_target = 0;
    }

    fn prepare(&mut self, task: Task, commands: Vec<String>) {
        match self.conn.request(commands) {
            Ok(req) => {
                self.pending = Some((task, req));
                self.error.clear();
                // The confirmation page lives in the Rules workspace, even when triggered
                // from the sidebar while the interactive Shell is visible.
                self.workspace = 0;
                self.view_seen = u8::MAX;
            }
            Err(e) => {
                self.failed = true;
                self.status = e.clone();
                self.error = e;
            }
        }
    }

    fn terminal_running(&self) -> bool {
        self.terminal
            .as_ref()
            .map(|shell| shell.is_running())
            .unwrap_or(false)
    }

    /// Rule commands never open a separate SSH connection. If no interactive shell is
    /// running, open it and ask the user to finish logging in (password/OTP/bastion menu)
    /// before clicking the action again.
    fn ensure_shell(&mut self, ctx: &egui::Context, action: &str) -> bool {
        if self.terminal_running() {
            return true;
        }
        self.start_terminal(ctx);
        if self.terminal_running() {
            self.failed = false;
            self.status = if self.prefs.english {
                format!(
                    "Interactive Shell opened. Complete SSH login (including OTP / bastion asset selection), reach the target host's shell prompt, then click \"{action}\" again."
                )
            } else {
                format!(
                    "已打开交互 Shell。请先完成登录（含 OTP / 堡垒机资产选择），到达目标主机 Shell 提示符后再次点击「{action}」。"
                )
            };
        }
        false
    }

    fn prepare_read(&mut self) {
        self.prepare(Task::Read, rules::read(self.table));
    }

    fn prepare_save(&mut self) {
        if let Some(system) = self.system {
            self.prepare(Task::Save, vec![system.save_command().to_owned()]);
        }
    }

    fn prepare_batch(&mut self) {
        if self.batch.is_empty() {
            self.status = "没有待应用的变更".into();
            self.failed = true;
            return;
        }
        if self.stale || !self.loaded {
            self.status = "规则已过期，请先刷新并核对后再应用。".into();
            self.failed = true;
            return;
        }
        match self.batch.sudo_commands(self.table) {
            Ok(commands) => self.prepare(Task::Write, commands),
            Err(e) => {
                self.failed = true;
                self.status = e.clone();
                self.error = e;
            }
        }
    }

    /// Executes the confirmed request inside the active interactive shell. The shell
    /// becomes the focus of the window while the command runs; no new SSH process starts.
    fn start_pending(&mut self, ctx: &egui::Context) {
        let Some((task, request)) = self.pending.take() else {
            return;
        };
        let ready = self
            .terminal
            .as_ref()
            .map(|shell| shell.is_running() && !shell.is_busy())
            .unwrap_or(false);
        if !ready {
            self.failed = true;
            self.status = "交互 Shell 未连接或正忙，请先点击「连接 SSH」并完成登录后再试。".into();
            return;
        }
        let result = match self.terminal.as_mut() {
            Some(shell) => shell.execute_commands(request.commands()),
            None => Err("交互 Shell 未连接，请先点击「连接 SSH」并完成登录后再试。".into()),
        };
        match result {
            Ok(()) => {
                self.exec_task = Some(task);
                self.workspace = 1;
                self.view_seen = u8::MAX;
                self.failed = false;
                self.status = self
                    .prefs
                    .t(
                        "正在交互 Shell 中直接输入已确认的命令… 如出现 sudo 密码提示，请在终端中输入。",
                        "Typing the confirmed commands directly into the interactive Shell… If sudo asks for a password, type it in the terminal.",
                    )
                    .into();
                ctx.request_repaint();
            }
            Err(e) => {
                self.failed = true;
                self.status = e;
            }
        }
    }

    /// Turns a finished shell execution into the workbench result.
    fn finish_shell(&mut self, task: Task, outcome: Result<ExecOutcome, String>) {
        let success = outcome.is_ok();
        self.apply_result(task, outcome);
        if success {
            // Show the loaded/updated rule table immediately; the terminal output remains
            // available in the interactive Shell tab.
            self.workspace = 0;
            self.view_seen = u8::MAX;
        }
    }

    fn apply_result(&mut self, task: Task, output: Result<ExecOutcome, String>) {
        let l = self.prefs;
        match task {
            Task::Read => match output {
                Ok(out) => {
                    // Command 1 is the `-L -vn --line` table view; command 2 is the `-S` spec dump.
                    let listing_text = out.outputs.first().cloned().unwrap_or_default();
                    let dump_text = out
                        .outputs
                        .get(1)
                        .cloned()
                        .unwrap_or_default()
                        .replace("\r\n", "\n");
                    let listing = rules::parse_listing(&listing_text);
                    let parsed = rules::parse_s_output(&dump_text);
                    let previous_chain_filter = self.filter_chain.clone();
                    let previous_system = self.system;
                    self.clear_rules();
                    match parsed {
                        Ok((chains, rows)) => {
                            let count = rows.len();
                            let chain_count = chains.len();
                            if !previous_chain_filter.is_empty()
                                && chains.iter().any(|c| c == &previous_chain_filter)
                            {
                                self.filter_chain = previous_chain_filter;
                            }
                            // Keep a manually chosen persistence format across refreshes.
                            self.system = previous_system;
                            self.chains = chains;
                            self.rows = rows;
                            self.stats = listing;
                            self.dump = dump_text;
                            self.loaded = true;
                            self.failed = false;
                            self.error.clear();
                            self.status = if l.english {
                                format!("Loaded {count} rules across {chain_count} chains.")
                            } else {
                                format!("已读取 {count} 条规则，{chain_count} 条链。")
                            };
                        }
                        Err(e) => {
                            self.failed = true;
                            self.status = e;
                        }
                    }
                }
                Err(e) => {
                    self.clear_rules();
                    self.failed = true;
                    self.status = e;
                }
            },
            Task::Write => {
                self.stale = true;
                self.batch.clear();
                self.draft = None;
                match output {
                    Ok(_) => {
                        self.failed = false;
                        self.status = if l.english {
                            "Batch rules applied. Refresh to verify, then save them to the persistence file."
                                .into()
                        } else {
                            "批量规则已应用。请刷新规则核对，再保存到持久化文件。".into()
                        };
                    }
                    Err(e) => {
                        self.failed = true;
                        self.status = e;
                    }
                }
            }
            Task::Save => match output {
                Ok(out) => {
                    self.failed = false;
                    let path = self
                        .system
                        .map(|s| s.path().to_owned())
                        .unwrap_or_else(|| "/etc/iptables/rules.v4".into());
                    let base = if l.english {
                        format!("Persistence command finished for {path}")
                    } else {
                        format!("持久化保存命令已执行：{path}")
                    };
                    let detail = out.output();
                    let detail = detail.trim();
                    self.status = if detail.is_empty() {
                        base
                    } else {
                        format!("{base}  {detail}")
                    };
                }
                Err(e) => {
                    self.failed = true;
                    self.status = e;
                }
            },
        }
    }

    // ------------------------------------------------------------------ sidebar

    fn sidebar(&mut self, ui: &mut Ui) {
        let l = self.prefs;
        ui.spacing_mut().item_spacing.y = 6.0;
        if let Some(profile) = self.sessions.ui(ui, l, &self.conn, self.table) {
            self.apply_profile(profile);
        }
        let before = (self.conn.clone(), self.table);
        ui.heading(l.t("服务器连接", "Connection"));
        let mode = self.conn.mode;
        let modes = [
            (Mode::Direct, l.t("SSH 直连 / 堡垒机", "Direct SSH / bastion")),
            (Mode::Proxy, l.t("SSH 跳板 · ProxyJump", "SSH ProxyJump")),
        ];
        egui::ComboBox::from_id_salt("mode")
            .width(238.)
            .selected_text(modes.iter().find(|(m, _)| *m == mode).unwrap().1)
            .show_ui(ui, |ui| {
                for (m, label) in modes {
                    ui.selectable_value(&mut self.conn.mode, m, label);
                }
            });
        if self.conn.mode == Mode::Proxy {
            field(
                ui,
                l.t("跳板地址", "Jump host"),
                &mut self.conn.proxy,
                "user@bastion:22",
            );
        }
        field(
            ui,
            l.t("目标主机 / 堡垒机地址", "Host / bastion gateway"),
            &mut self.conn.host,
            "203.0.113.10 / jms.example.com",
        );
        field(
            ui,
            l.t("SSH 端口", "SSH port"),
            &mut self.conn.port,
            "22",
        );
        field(
            ui,
            l.t("SSH 用户名", "SSH username"),
            &mut self.conn.user,
            "root",
        );
        ui.separator();
        ui.strong(l.t("SSH 认证方式", "SSH authentication"));
        let methods = [
            (Auth::Agent, l.t("自动 · SSH Agent / 配置", "Auto · SSH Agent / config")),
            (
                Auth::Password,
                l.t("密码 / OTP · 在 Shell 中输入", "Password / OTP · type in Shell"),
            ),
            (
                Auth::Key,
                l.t("私钥文件 · 在 Shell 中输入口令", "Private key · passphrase in Shell"),
            ),
        ];
        egui::ComboBox::from_id_salt("auth")
            .width(238.)
            .selected_text(methods.iter().find(|(m, _)| *m == self.conn.auth).unwrap().1)
            .show_ui(ui, |ui| {
                for (method, label) in methods {
                    ui.selectable_value(&mut self.conn.auth, method, label);
                }
            });
        match self.conn.auth {
            Auth::Agent => {
                ui.weak(l.t(
                    "使用 SSH Agent / ~/.ssh/config / 默认密钥。",
                    "Uses the SSH agent, ~/.ssh/config or default keys.",
                ));
            }
            Auth::Password => {
                ui.weak(l.t(
                    "连接 SSH 后在交互窗口中输入密码 / OTP；JumpServer 等堡垒机菜单也在窗口中完成。不保存密码。",
                    "Enter password / OTP in the interactive Shell; bastion menus such as JumpServer are handled there too. Nothing is saved.",
                ));
            }
            Auth::Key => {
                if ui.button(l.t("选择私钥文件…", "Choose private key…")).clicked() {
                    let mut dialog = rfd::FileDialog::new().set_title(l.t(
                        "选择 SSH 私钥（不要选 .pub 公钥）",
                        "Choose SSH private key (not .pub)",
                    ));
                    let home = std::env::var_os(if cfg!(windows) { "USERPROFILE" } else { "HOME" })
                        .map(|p| std::path::PathBuf::from(p).join(".ssh"));
                    if let Some(dir) = std::path::Path::new(&self.conn.key)
                        .parent()
                        .filter(|d| d.is_dir())
                        .map(|d| d.to_owned())
                        .or(home.filter(|d| d.is_dir()))
                    {
                        dialog = dialog.set_directory(dir);
                    }
                    if let Some(file) = dialog.pick_file() {
                        self.conn.key = file.to_string_lossy().into_owned();
                    }
                }
                ui.add(
                    egui::TextEdit::singleline(&mut self.conn.key)
                        .desired_width(236.)
                        .hint_text(l.t("私钥绝对路径", "Absolute key path")),
                )
                .on_hover_text(&self.conn.key);
                ui.weak(l.t(
                    "会话仅保存路径，不保存私钥内容；加密私钥的口令在交互 Shell 中输入。",
                    "Sessions store the path, never key contents. An encrypted key's passphrase is typed in the Shell.",
                ));
            }
        }
        ui.separator();
        ui.horizontal(|ui| {
            ui.label(l.t("规则表", "Table"));
            egui::ComboBox::from_id_salt("table")
                .width(150.)
                .selected_text(self.table)
                .show_ui(ui, |ui| {
                    for table in TABLES {
                        ui.selectable_value(&mut self.table, table, table);
                    }
                });
        });
        if before.0 != self.conn {
            self.sessions.changed();
            self.clear_rules();
            // The running terminal belongs to the old connection settings; force a fresh login.
            self.terminal = None;
            self.search.clear();
            self.failed = false;
            self.status = "连接信息已变更，请点击「连接 SSH」重新登录后再读取规则。".into();
        } else if before.1 != self.table {
            self.sessions.changed();
            self.clear_rules();
            self.search.clear();
            self.failed = false;
            self.status = "规则表已切换，请读取该表的规则。".into();
        }
        let reload = if !self.loaded {
            l.t("读取规则", "Load rules")
        } else {
            l.t("刷新规则", "Refresh rules")
        };
        let mut reload_clicked = false;
        let mut ssh_clicked = false;
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 8.0;
            let width = ((ui.available_width() - 8.0) / 2.0).max(96.0);
            if ui
                .add_sized(
                    [width, 38.],
                    egui::Button::new(RichText::new(reload).strong().color(Color32::WHITE))
                        .fill(rgb(0x3d6df2)),
                )
                .on_hover_text(l.t(
                    "读取远端规则：在交互 Shell 中直接输入 sudo iptables -t <表> -L -vn --line 查看表格（含计数与序号），以及 sudo iptables -t <表> -S 获取精确规则；确认后执行。",
                    "Load remote rules by typing sudo iptables -t <table> -L -vn --line (table view with counters and line numbers) and sudo iptables -t <table> -S (exact specs) directly into the interactive Shell after confirmation.",
                ))
                .clicked()
            {
                reload_clicked = true;
            }
            let ssh_color = accent(ui);
            let ssh_fill = mix(
                ui.visuals().panel_fill,
                ssh_color,
                if l.dark { 0.16 } else { 0.12 },
            );
            if ui
                .add_sized(
                    [width, 38.],
                    egui::Button::new(
                        RichText::new(l.t("连接 SSH", "Connect SSH"))
                            .strong()
                            .color(ssh_color),
                    )
                    .fill(ssh_fill)
                    .stroke(Stroke::new(1.0_f32, with_alpha(ssh_color, 0.6))),
                )
                .on_hover_text(l.t(
                    "不读取规则，直接用当前连接信息打开交互式 Shell",
                    "Open an interactive shell with the current connection, without loading rules",
                ))
                .clicked()
            {
                ssh_clicked = true;
            }
        });
        if reload_clicked {
            let action = l.t("读取规则", "Load rules");
            if self.ensure_shell(ui.ctx(), action) {
                self.prepare_read();
            }
        }
        if ssh_clicked {
            self.start_terminal(ui.ctx());
        }
        ui.separator();
        ui.strong(l.t("持久化保存（全部 IPv4 表）", "Persistence (all IPv4 tables)"));
        ui.weak(l.t(
            "选择服务器系统，保存时会在交互 Shell 中直接输入对应的 sudo 命令。",
            "Choose the server OS; saving types the matching sudo command into the interactive Shell.",
        ));
        for system in [System::Debian, System::CentOS] {
            ui.radio_value(&mut self.system, Some(system), system.label());
        }
        if let Some(system) = self.system {
            ui.monospace(system.save_command());
        }
        let can_save = self.system.is_some() && self.loaded;
        if ui
            .add_enabled(
                can_save,
                egui::Button::new(l.t("持久化保存到服务器", "Save persistently on server"))
                    .min_size(egui::vec2(ui.available_width(), 34.)),
            )
            .on_hover_text(l.t(
                "Debian 11+ 输入 sudo netfilter-persistent save；RHEL 7+ 输入 sudo service iptables save。执行前需要确认；如 sudo 要求密码请在终端输入。",
                "Types sudo netfilter-persistent save on Debian 11+ or sudo service iptables save on RHEL 7+ into the interactive Shell after confirmation. Enter the sudo password in the terminal if asked.",
            ))
            .clicked()
        {
            let action = l.t("持久化保存", "Save persistently");
            if self.ensure_shell(ui.ctx(), action) {
                self.prepare_save();
            }
        }
        ui.separator();
        ui.weak(l.t(
            "OpenSSH · 直接输入 sudo 命令 · 所有命令在交互 Shell 内执行",
            "OpenSSH · direct sudo commands · everything runs inside the interactive Shell",
        ));
    }

    fn apply_profile(&mut self, profile: Profile) {
        self.conn = profile.conn;
        self.table = TABLES
            .into_iter()
            .find(|t| *t == profile.table)
            .unwrap_or("nat");
        self.search.clear();
        self.clear_rules();
        self.terminal = None;
        self.workspace = 0;
        self.failed = false;
        self.view_seen = u8::MAX;
        self.status = "会话已载入，请点击「连接 SSH」完成登录。".into();
    }

    // ------------------------------------------------------------------ terminal

    fn start_terminal(&mut self, ctx: &egui::Context) {
        let l = self.prefs;
        match self.conn.terminal_args() {
            Ok(args) => {
                let label = format!("{}@{}:{}", self.conn.user, self.conn.host, self.conn.port);
                match Shell::start(&args, &label, ctx) {
                    Ok(shell) => {
                        self.terminal = Some(shell);
                        self.workspace = 1;
                        self.view_seen = u8::MAX;
                        self.failed = false;
                        self.status = l.t("交互终端已启动。", "Interactive terminal started.").into();
                        ctx.request_repaint();
                    }
                    Err(e) => {
                        self.failed = true;
                        self.status = e.clone();
                        self.error = e;
                    }
                }
            }
            Err(e) => {
                self.failed = true;
                self.status = e.clone();
                self.error = e;
            }
        }
    }

    fn shell_ui(&mut self, ui: &mut Ui, time: f32) {
        let l = self.prefs;
        if let Some(shell) = self.terminal.as_mut() {
            shell.pump();
        }
        let running = self.terminal.as_ref().map(|s| s.is_running()).unwrap_or(false);
        let mut start = false;
        let mut close = false;
        let mut disconnect = false;
        let mut copy = false;

        ui.horizontal(|ui| {
            ui.heading(RichText::new(l.t("交互 Shell", "Interactive shell")).size(24.).strong());
            ui.add_space(6.);
            if let Some(label) = self.terminal.as_ref().map(|s| s.label().to_owned()) {
                badge(ui, &label, accent(ui));
            }
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if running {
                    if ui.button(l.t("断开终端", "Disconnect")).clicked() {
                        disconnect = true;
                    }
                } else if self.terminal.is_some() {
                    if ui.button(l.t("关闭", "Close")).clicked() {
                        close = true;
                    }
                    if ui.button(l.t("重新连接", "Reconnect")).clicked() {
                        start = true;
                    }
                }
                if self.terminal.is_some() && ui.button(l.t("复制屏幕", "Copy screen")).clicked() {
                    copy = true;
                }
            });
        });
        ui.add_space(2.);
        ui.separator();

        if let Some(shell) = self.terminal.as_mut() {
            // The terminal bar inside the dark surface.
            ui.horizontal(|ui| {
                let (dot, status_text): (Color32, String) = match shell.state() {
                    shell::State::Running if shell.is_busy() => (
                        warn(ui),
                        l.t(
                            "正在交互 Shell 中直接输入并执行命令… 如出现 sudo 密码提示，请在此终端中输入（右键可粘贴）",
                            "Typing and running the confirmed commands in this Shell… If sudo asks for a password, type or right-click paste it here",
                        )
                        .to_owned(),
                    ),
                    shell::State::Running => (
                        accent(ui),
                        l.t("会话进行中 · 点击终端后直接输入，右键复制/粘贴，滚轮回看历史", "Session live · click and type, right-click to copy/paste, wheel scrolls history").to_owned(),
                    ),
                    shell::State::Exited(code) => (
                        warn(ui),
                        if l.english {
                            if *code == 0 { "Session ended (exit 0)".to_owned() } else { format!("Session ended (exit {code})") }
                        } else {
                            format!("会话已结束（exit {code}）")
                        },
                    ),
                    shell::State::Disconnected => (warn(ui), l.t("会话已断开", "Session disconnected").to_owned()),
                    shell::State::Failed(_) => (danger(ui), l.t("终端进程异常退出", "Terminal process failed").to_owned()),
                };
                ui.colored_label(dot, "●");
                ui.colored_label(ui.visuals().weak_text_color(), status_text);
            });
            ui.add_space(4.);
            shell.show(ui, time, l.motion, l);
        } else {
            let avail = ui.available_height();
            ui.add_space((avail * 0.10).clamp(4.0, 70.0));
            ui.vertical_centered(|ui| {
                appearance::terminal_art(ui, time);
                ui.add_space(8.);
                ui.heading(l.t("直接登录远端 Shell", "Straight into the remote shell"));
                ui.add_space(2.);
                let summary = if self.conn.host.trim().is_empty() {
                    l.t("先在左侧填写连接信息", "Fill in the connection details first").to_owned()
                } else {
                    format!(
                        "{}@{}:{} · {}",
                        self.conn.user,
                        self.conn.host,
                        self.conn.port,
                        match self.conn.auth {
                            Auth::Agent => "Agent / config",
                            Auth::Password => l.t("密码 / OTP 在终端输入", "password / OTP in terminal"),
                            Auth::Key => l.t("私钥 / 口令在终端输入", "key / passphrase in terminal"),
                        }
                    )
                };
                ui.label(summary);
                ui.add_space(2.);
                ui.weak(l.t(
                    "连接后在本窗口完成登录（密码 / OTP / 私钥口令 / JumpServer 堡垒机菜单）。之后读取、批量应用和持久化保存都会在本窗口内执行。",
                    "Complete login in this window (password / OTP / key passphrase / JumpServer menu). Rule loads, batch applies and persistence saves then run in this same Shell.",
                ));
                ui.add_space(10.);
                if primary(ui, l.t("连接终端", "Connect terminal")) {
                    start = true;
                }
                ui.add_space(8.);
                ui.weak(l.t(
                    "在终端中手工输入的命令直接生效；规则工作台里的命令仍会先确认，再发送到本窗口执行。",
                    "Commands you type here run immediately. Commands from the rule workbench still require confirmation, then execute in this window.",
                ));
            });
        }

        if start {
            self.start_terminal(ui.ctx());
        } else if disconnect {
            if let Some(shell) = self.terminal.as_mut() {
                shell.disconnect();
            }
            self.status = "已断开交互终端。".into();
        } else if close {
            self.terminal = None;
        } else if copy {
            if let Some(shell) = self.terminal.as_ref() {
                let text = shell.screen_text();
                ui.ctx().copy_text(text);
                self.status = if l.english {
                    "Terminal screen copied.".into()
                } else {
                    "已复制终端屏幕文本。".into()
                };
            }
        }
    }

    // ------------------------------------------------------------------ rule list

    fn visible(&self, rule: &Rule, query: &str) -> bool {
        if self.table == "nat" {
            match self.filter_target {
                1 if rule.target != "SNAT" => return false,
                2 if rule.target != "DNAT" => return false,
                _ => {}
            }
        }
        if !self.filter_chain.is_empty() && rule.chain != self.filter_chain {
            return false;
        }
        if !self.filter_proto.is_empty() {
            const KNOWN: [&str; 3] = ["tcp", "udp", "icmp"];
            if self.filter_proto == "other" {
                if KNOWN.contains(&rule.proto.as_str()) || rule.proto.is_empty() {
                    return false;
                }
            } else if rule.proto != self.filter_proto {
                return false;
            }
        }
        if query.is_empty() {
            return true;
        }
        let haystack = format!(
            "{} {} {} {} {} {} {} {} {} {} {}",
            rule.chain,
            rule.number,
            rule.target,
            rule.proto,
            rule.src,
            rule.sport,
            rule.dst,
            rule.dport,
            rule.to,
            rule.comment,
            rule.spec
        )
        .to_lowercase();
        haystack.contains(query)
    }

    /// Filtering for a paired DNAT + SNAT entry: chain/protocol filters match when either
    /// member matches, and a target chip (SNAT or DNAT) always matches the pair.
    fn pair_visible(&self, dnat: &Rule, snat: &Rule, query: &str) -> bool {
        if !self.filter_chain.is_empty()
            && dnat.chain != self.filter_chain
            && snat.chain != self.filter_chain
        {
            return false;
        }
        if !self.filter_proto.is_empty() {
            if self.filter_proto == "other" || dnat.proto != self.filter_proto {
                return false;
            }
        }
        if query.is_empty() {
            return true;
        }
        let haystack = format!(
            "{} {} {} {} {} {} {} {} {} {} {} {} {} {} {} {} {} {} {} {} {} {} {} {}",
            dnat.chain,
            dnat.number,
            dnat.target,
            dnat.proto,
            dnat.src,
            dnat.sport,
            dnat.dst,
            dnat.dport,
            dnat.to,
            dnat.comment,
            dnat.spec,
            dnat.rendered_spec(),
            snat.chain,
            snat.number,
            snat.target,
            snat.proto,
            snat.src,
            snat.sport,
            snat.dst,
            snat.dport,
            snat.to,
            snat.comment,
            snat.spec,
            snat.rendered_spec()
        )
        .to_lowercase();
        haystack.contains(query)
    }

    fn open_new(&mut self, target: &str) {
        let mut rule = Rule::new(target);
        if !self.chains.iter().any(|c| c == &rule.chain) {
            if let Some(chain) = self.chains.first() {
                rule.chain = chain.clone();
            }
        }
        self.error.clear();
        self.draft = Some(Draft {
            rule,
            original: None,
        });
    }

    fn open_edit(&mut self, rule: &Rule) {
        let shown = self
            .batch
            .updated_for(rule)
            .cloned()
            .unwrap_or_else(|| rule.clone());
        // Keep any staged replacement in place: cancelling the editor preserves it, while
        // submitting the editor updates it in place (or removes it when reverted to original).
        self.error.clear();
        self.draft = Some(Draft {
            rule: shown,
            original: Some(rule.clone()),
        });
    }

    fn stage_delete(&mut self, rule: &Rule) {
        match self.batch.toggle_delete(rule) {
            Ok(true) => {
                self.failed = false;
                self.status = self.prefs.t("已加入待应用队列。", "Staged. Nothing runs until you preview and apply the batch.").into();
            }
            Ok(false) => {
                self.failed = false;
                self.status = self.prefs.t("已取消该项。", "Removed from the staged queue.").into();
            }
            Err(e) => {
                self.failed = true;
                self.status = e;
            }
        }
    }

    fn queue_draft(&mut self, draft: Draft) -> bool {
        let result = match draft.original {
            Some(original) => self.batch.queue_edit(original, draft.rule),
            None => self.batch.queue_new(draft.rule).map(|_| true),
        };
        match result {
            Ok(true) => {
                self.error.clear();
                self.failed = false;
                self.status = self.prefs.t("已加入待应用队列。", "Staged. Nothing runs until you preview and apply the batch.").into();
                true
            }
            Ok(false) => {
                self.error.clear();
                self.failed = false;
                self.status = self.prefs.t("规则没有变化。", "The rule is unchanged.").into();
                true
            }
            Err(e) => {
                self.failed = true;
                self.status = e.clone();
                self.error = e;
                false
            }
        }
    }

    fn open_pair_new(&mut self) {
        self.error.clear();
        self.pair_draft = Some(PairDraft {
            original: None,
            form: PairForm::default(),
        });
    }

    fn open_pair_edit(&mut self, dnat: &Rule, snat: &Rule) {
        // Prefill any staged pair edit; cancelling the editor keeps that staged edit intact.
        let shown_dnat = self
            .batch
            .updated_for(dnat)
            .cloned()
            .unwrap_or_else(|| dnat.clone());
        let shown_snat = self
            .batch
            .updated_for(snat)
            .cloned()
            .unwrap_or_else(|| snat.clone());
        self.error.clear();
        self.pair_draft = Some(PairDraft {
            original: Some((dnat.clone(), snat.clone())),
            form: PairForm::from_rules(&shown_dnat, &shown_snat),
        });
    }

    fn stage_pair_delete(&mut self, dnat: &Rule, snat: &Rule) {
        match self.batch.toggle_pair_delete(dnat, snat) {
            Ok(true) => {
                self.failed = false;
                self.status = self
                    .prefs
                    .t(
                        "已加入待应用队列：成对删除 DNAT + SNAT。",
                        "Staged a paired DNAT + SNAT deletion.",
                    )
                    .into();
            }
            Ok(false) => {
                self.failed = false;
                self.status = self
                    .prefs
                    .t("已取消该项（成对删除）。", "Paired deletion removed from the queue.")
                    .into();
            }
            Err(e) => {
                self.failed = true;
                self.status = e;
            }
        }
    }

    fn queue_pair_draft(&mut self, draft: PairDraft) -> bool {
        let (dnat, snat) = match build_pair(&draft.form) {
            Ok(pair) => pair,
            Err(e) => {
                self.failed = true;
                self.status = e.clone();
                self.error = e;
                return false;
            }
        };
        let result = match draft.original {
            None => self.batch.queue_pair(dnat, snat).map(|_| (true, true)),
            Some((original_dnat, original_snat)) => {
                self.batch
                    .queue_pair_edit(original_dnat, dnat, original_snat, snat)
            }
        };
        match result {
            Ok((changed_dnat, changed_snat)) if changed_dnat || changed_snat => {
                self.error.clear();
                self.failed = false;
                self.status = self
                    .prefs
                    .t(
                        "已将成对规则（DNAT + SNAT）加入待应用队列。",
                        "Staged the DNAT + SNAT pair. Nothing runs until you preview and apply.",
                    )
                    .into();
                true
            }
            Ok(_) => {
                self.error.clear();
                self.failed = false;
                self.status = self.prefs.t("成对规则没有变化。", "The pair is unchanged.").into();
                true
            }
            Err(e) => {
                self.failed = true;
                self.status = e.clone();
                self.error = e;
                false
            }
        }
    }

    fn list_ui(&mut self, ui: &mut Ui, time: f32) {
        let l = self.prefs;
        let mut focus_search = false;
        if self.workspace == 0
            && self.draft.is_none()
            && self.pair_draft.is_none()
            && self.pending.is_none()
            && self.exec_task.is_none()
        {
            let typing = ui.ctx().wants_keyboard_input();
            let (slash, ctrl_enter) = ui.input(|i| {
                (
                    i.key_pressed(egui::Key::Slash),
                    (i.modifiers.ctrl || i.modifiers.command) && i.key_pressed(egui::Key::Enter),
                )
            });
            if slash && !typing {
                focus_search = true;
            }
            if ctrl_enter && !self.batch.is_empty() && !self.stale {
                let action = l.t("预览并应用", "Preview & apply");
                if self.ensure_shell(ui.ctx(), action) {
                    self.prepare_batch();
                }
            }
        }

        let pair_links = if self.table == "nat" {
            find_pairs(&self.rows)
        } else {
            Vec::new()
        };

        ui.horizontal_wrapped(|ui| {
            ui.heading(
                RichText::new(format!(
                    "{}  /  {}",
                    self.table.to_uppercase(),
                    l.t("规则工作台", "Rule workbench")
                ))
                .size(24.)
                .strong(),
            );
            ui.add_space(4.);
            pill(ui, format!("{} {}", self.rows.len(), l.t("规则", "rules")), blue(ui));
            pill(ui, format!("{} {}", self.chains.len(), l.t("链", "chains")), violet(ui));
            if !pair_links.is_empty() {
                pill(
                    ui,
                    format!("{} {}", pair_links.len(), l.t("对规则", "pairs")),
                    accent(ui),
                );
            }
            if !self.batch.is_empty() {
                pill(ui, format!("{} {}", self.batch.len(), l.t("待应用", "staged")), warn(ui));
            }
            if self.stale {
                pill(ui, l.t("需刷新", "stale").to_owned(), danger(ui));
            }
        });

        ui.add_space(6.);
        ui.horizontal_wrapped(|ui| {
            let can_edit = !self.chains.is_empty()
                && !self.stale
                && self.draft.is_none()
                && self.pair_draft.is_none();
            ui.add_enabled_ui(can_edit, |ui| {
                if self.table == "nat" {
                    let pair_chains = self.chains.iter().any(|c| c == "PREROUTING")
                        && self.chains.iter().any(|c| c == "POSTROUTING");
                    if ui
                        .add_enabled(
                            pair_chains,
                            egui::Button::new(
                                RichText::new(l.t("+ 成对规则", "+ NAT pair"))
                                    .strong()
                                    .color(Color32::WHITE),
                            )
                            .fill(rgb(0x6d4be0)),
                        )
                        .on_hover_text(l.t(
                            "一次创建 DNAT（PREROUTING）+ 回程 SNAT（POSTROUTING）两条规则",
                            "Create a DNAT (PREROUTING) rule and its return SNAT (POSTROUTING) rule together",
                        ))
                        .clicked()
                    {
                        self.open_pair_new();
                    }
                    for t in ["SNAT", "DNAT"] {
                        if ui.button(format!("+ {t}")).clicked() {
                            self.open_new(t);
                        }
                    }
                }
                if ui
                    .button(RichText::new(l.t("+ 自定义规则", "+ Custom rule")).strong())
                    .on_hover_text(l.t(
                        "直接填写链名之后的完整参数，支持扩展匹配与任意目标",
                        "Enter full rule arguments after the chain name; any match or target is allowed",
                    ))
                    .clicked()
                {
                    self.open_new("");
                }
            });
            let can_export = self.loaded && !self.stale && !self.dump.is_empty();
            ui.separator();
            if ui
                .add_enabled(
                    can_export,
                    egui::Button::new(
                        RichText::new(l.t("导出配置命令", "Export commands")).strong(),
                    ),
                )
                .on_hover_text(l.t(
                    "把当前读取到的表导出为可复制的 sudo iptables 配置命令（逐行可直接输入执行）",
                    "Export the loaded table as direct sudo iptables configuration commands",
                ))
                .clicked()
            {
                self.export_open = true;
                self.view_seen = u8::MAX;
            }
            if !self.rows.is_empty() {
                ui.separator();
                let search = ui.add(
                    egui::TextEdit::singleline(&mut self.search)
                        .id(egui::Id::new("rule-search"))
                        .desired_width(225.)
                        .hint_text(l.t("按 / 搜索 IP、端口、链、备注", "Search IP, port, chain, comment")),
                );
                if focus_search {
                    search.request_focus();
                }
                if !self.search.is_empty() && ui.small_button("×").clicked() {
                    self.search.clear();
                }
                let chain_label = if self.filter_chain.is_empty() {
                    l.t("全部链", "All chains").to_owned()
                } else {
                    self.filter_chain.clone()
                };
                let chains_for_filter = self.chains.clone();
                egui::ComboBox::from_id_salt("filter-chain")
                    .width(116.)
                    .selected_text(chain_label)
                    .show_ui(ui, |ui| {
                        ui.selectable_value(&mut self.filter_chain, String::new(), l.t("全部链", "All chains"));
                        for chain in &chains_for_filter {
                            ui.selectable_value(&mut self.filter_chain, chain.clone(), chain);
                        }
                    });
                egui::ComboBox::from_id_salt("filter-proto")
                    .width(92.)
                    .selected_text(match self.filter_proto.as_str() {
                        "" => l.t("全部协议", "Any proto"),
                        "tcp" => "tcp",
                        "udp" => "udp",
                        "icmp" => "icmp",
                        _ => l.t("其他", "Other"),
                    })
                    .show_ui(ui, |ui| {
                        ui.selectable_value(&mut self.filter_proto, String::new(), l.t("全部协议", "Any proto"));
                        for p in ["tcp", "udp", "icmp"] {
                            ui.selectable_value(&mut self.filter_proto, p.to_owned(), p);
                        }
                        ui.selectable_value(&mut self.filter_proto, "other".to_owned(), l.t("其他", "Other"));
                    });
            }
        });

        if self.table == "nat" && !self.chains.is_empty() {
            ui.add_space(2.);
            ui.horizontal_wrapped(|ui| {
                let targets = self
                    .rows
                    .iter()
                    .filter(|r| r.target == "SNAT")
                    .count();
                let dnats = self.rows.iter().filter(|r| r.target == "DNAT").count();
                for (value, label, count) in [
                    (0u8, l.t("全部规则", "All rules"), self.rows.len()),
                    (1u8, "SNAT", targets),
                    (2u8, "DNAT", dnats),
                ] {
                    let text = format!("{label} · {count}");
                    if ui
                        .selectable_label(
                            self.filter_target == value,
                            RichText::new(text).strong(),
                        )
                        .clicked()
                    {
                        self.filter_target = value;
                    }
                }
            });
        }
        ui.separator();

        if self.stale {
            egui::Frame::new()
                .fill(with_alpha(warn(ui), 0.10))
                .stroke(Stroke::new(1.0_f32, with_alpha(warn(ui), 0.45)))
                .corner_radius(10)
                .inner_margin(10)
                .show(ui, |ui| {
                    ui.horizontal_wrapped(|ui| {
                        ui.colored_label(warn(ui), RichText::new("▲").strong());
                        ui.label(l.t(
                            "运行中的规则已变化，当前列表是旧快照。请点击左侧「刷新规则」并确认；刷新前不能继续暂存变更。",
                            "The live rules changed and this list is a stale snapshot. Confirm Refresh rules on the left before staging more changes.",
                        ));
                    });
                });
            ui.add_space(6.);
        }

        if self.failed && !self.status.is_empty() {
            egui::Frame::new()
                .fill(with_alpha(danger(ui), 0.09))
                .stroke(Stroke::new(1.0_f32, with_alpha(danger(ui), 0.42)))
                .corner_radius(10)
                .inner_margin(10)
                .show(ui, |ui| {
                    egui::ScrollArea::vertical()
                        .id_salt("error-banner")
                        .max_height(84.)
                        .show(ui, |ui| {
                            ui.colored_label(danger(ui), l.message(&self.status));
                        });
                });
            ui.add_space(6.);
        }

        if self.chains.is_empty() {
            ui.add_space((ui.available_height() * 0.16).clamp(10.0, 96.0));
            ui.vertical_centered(|ui| {
                appearance::network(ui, time);
                ui.heading(l.t("连接并读取远程规则", "Connect and load remote rules"));
                ui.label(l.t(
                    "先点击「连接 SSH」并在交互 Shell 中完成登录，再点击「读取规则」并确认；命令会在该 Shell 窗口内执行。",
                    "Click Connect SSH and log in inside the interactive Shell, then Load rules and confirm; commands run inside that Shell window.",
                ));
                ui.weak(l.t(
                    "支持密码 / OTP 与 JumpServer 等堡垒机；到达目标 Linux 主机提示符后，即可成对或单条暂存新增、修改和删除。",
                    "Passwords, OTPs and bastion menus such as JumpServer are handled there. Once the target Linux prompt is ready, stage paired or single adds, edits and deletions.",
                ));
            });
            return;
        }

        let query = self.search.trim().to_lowercase();
        let tray_reserve = if self.batch.is_empty() { 0.0 } else { 190.0 };
        let scroll_height = (ui.available_height() - tray_reserve - 8.0).max(150.0);
        let mut delete_now: Option<Rule> = None;
        let mut edit_now: Option<Rule> = None;
        let mut delete_pair_now: Option<(Rule, Rule)> = None;
        let mut edit_pair_now: Option<(Rule, Rule)> = None;
        let mut visible = 0usize;
        let mut clear_filters = false;
        let mut paired_dnat = vec![false; self.rows.len()];
        let mut paired_snat = vec![false; self.rows.len()];
        for &(dnat_index, snat_index) in &pair_links {
            paired_dnat[dnat_index] = true;
            paired_snat[snat_index] = true;
        }

        egui::ScrollArea::both()
            .id_salt("rules-scroll")
            .max_height(scroll_height)
            .auto_shrink([false, false])
            .show(ui, |ui| {
                egui::Grid::new("rules")
                    .striped(true)
                    .spacing([12., 9.])
                    .min_col_width(30.)
                    .show(ui, |ui| {
                        for h in [
                            l.t("操作", "Actions"),
                            l.t("链 / 序号", "Chain / #"),
                            l.t("包 / 字节", "Pkts / bytes"),
                            l.t("动作", "Target"),
                            l.t("协议", "Proto"),
                            l.t("入 / 出", "In / Out"),
                            l.t("源 / 端口", "Source / port"),
                            l.t("目的 / 端口", "Destination / port"),
                            l.t("转换至", "Translate to"),
                            l.t("备注 / 参数", "Comment / arguments"),
                        ] {
                            ui.strong(h);
                        }
                        ui.end_row();

                        for (row_index, r) in self.rows.iter().enumerate() {
                            if paired_snat[row_index] {
                                // Rendered together with its DNAT partner.
                                continue;
                            }
                            if paired_dnat[row_index] {
                                let Some(&(_, snat_index)) =
                                    pair_links.iter().find(|(d, _)| *d == row_index)
                                else {
                                    continue;
                                };
                                let snat = &self.rows[snat_index];
                                if !self.pair_visible(r, snat, &query) {
                                    continue;
                                }
                                visible += 1;
                                let deleted = self.batch.delete_index(r).is_some()
                                    && self.batch.delete_index(snat).is_some();
                                let updated_dnat = self.batch.updated_for(r).cloned();
                                let updated_snat = self.batch.updated_for(snat).cloned();
                                let replaced = updated_dnat.is_some() || updated_snat.is_some();
                                let shown_dnat = updated_dnat.as_ref().unwrap_or(r);
                                let shown_snat = updated_snat.as_ref().unwrap_or(snat);

                                ui.horizontal(|ui| {
                                    if deleted {
                                        if ui.small_button(l.t("撤销", "Undo")).clicked() {
                                            delete_pair_now = Some((r.clone(), snat.clone()));
                                        }
                                    } else {
                                        if ui
                                            .add_enabled(
                                                !self.stale,
                                                egui::Button::new(l.t("编辑", "Edit")).small(),
                                            )
                                            .on_hover_text(l.t(
                                                "成对编辑：同时修改 DNAT 与 SNAT",
                                                "Edit the pair: change DNAT and SNAT together",
                                            ))
                                            .clicked()
                                        {
                                            edit_pair_now = Some((r.clone(), snat.clone()));
                                        }
                                        if ui
                                            .add_enabled(
                                                !self.stale,
                                                egui::Button::new(
                                                    RichText::new(l.t("删除", "Delete"))
                                                        .color(danger(ui)),
                                                )
                                                .small(),
                                            )
                                            .on_hover_text(l.t(
                                                "成对删除：同时删除 DNAT 与 SNAT",
                                                "Delete the pair: remove both DNAT and SNAT",
                                            ))
                                            .clicked()
                                        {
                                            delete_pair_now = Some((r.clone(), snat.clone()));
                                        }
                                    }
                                });
                                ui.vertical(|ui| {
                                    ui.add(
                                        egui::Label::new(
                                            RichText::new(format!("{} #{}", r.chain, r.number)).strong(),
                                        )
                                        .wrap_mode(egui::TextWrapMode::Extend),
                                    );
                                    ui.add(
                                        egui::Label::new(
                                            RichText::new(format!(
                                                "{} #{}",
                                                snat.chain, snat.number
                                            ))
                                            .weak()
                                            .monospace(),
                                        )
                                        .wrap_mode(egui::TextWrapMode::Extend),
                                    );
                                    if deleted {
                                        ui.colored_label(danger(ui), RichText::new(l.t("待删除", "deleting")).size(11.5).strong());
                                    } else if replaced {
                                        ui.colored_label(warn(ui), RichText::new(l.t("待修改", "edited")).size(11.5).strong());
                                    }
                                });
                                ui.vertical(|ui| {
                                    statistic(ui, self.stats.stat(&r.chain, r.number));
                                    statistic(ui, self.stats.stat(&snat.chain, snat.number));
                                });
                                ui.horizontal(|ui| {
                                    badge(ui, "DNAT", target_color(ui, "DNAT"));
                                    badge(ui, "SNAT", target_color(ui, "SNAT"));
                                });
                                ui.label(if shown_dnat.proto.is_empty() {
                                    l.t("全部", "all")
                                } else {
                                    shown_dnat.proto.as_str()
                                });
                                ui.vertical(|ui| {
                                    ui.monospace(interfaces(&shown_dnat.input, &shown_dnat.output));
                                    ui.monospace(interfaces(&shown_snat.input, &shown_snat.output));
                                });
                                ui.monospace(endpoint(&shown_dnat.src, &shown_dnat.sport));
                                ui.monospace(endpoint(&shown_dnat.dst, &shown_dnat.dport));
                                ui.vertical(|ui| {
                                    ui.monospace(shown_dnat.to.clone());
                                    ui.horizontal(|ui| {
                                        ui.colored_label(
                                            accent(ui),
                                            RichText::new("SNAT →").size(12.).strong(),
                                        );
                                        ui.monospace(shown_snat.to.clone());
                                    });
                                });
                                let comment = if !shown_dnat.comment.is_empty() {
                                    shown_dnat.comment.clone()
                                } else {
                                    shown_snat.comment.clone()
                                };
                                let hover = format!(
                                    "DNAT: {}\nSNAT: {}",
                                    shown_dnat.rendered_spec(),
                                    shown_snat.rendered_spec()
                                );
                                ui.label(if comment.is_empty() {
                                    format!("{} + {}", r.chain, snat.chain)
                                } else {
                                    short(&comment, 34)
                                })
                                .on_hover_text(hover);
                                ui.end_row();
                                continue;
                            }
                            if !self.visible(r, &query) {
                                continue;
                            }
                            visible += 1;
                            let deleted = self.batch.delete_index(r).is_some();
                            let replaced_rule = self.batch.updated_for(r).cloned();
                            let replaced = replaced_rule.is_some();
                            let shown = replaced_rule.as_ref().unwrap_or(r);

                            ui.horizontal(|ui| {
                                if deleted {
                                    if ui.small_button(l.t("撤销", "Undo")).clicked() {
                                        delete_now = Some(r.clone());
                                    }
                                } else {
                                    if ui
                                        .add_enabled(!self.stale, egui::Button::new(l.t("编辑", "Edit")).small())
                                        .clicked()
                                    {
                                        edit_now = Some(r.clone());
                                    }
                                    if ui
                                        .add_enabled(
                                            !self.stale,
                                            egui::Button::new(RichText::new(l.t("删除", "Delete")).color(danger(ui))).small(),
                                        )
                                        .clicked()
                                    {
                                        delete_now = Some(r.clone());
                                    }
                                }
                            });
                            ui.vertical(|ui| {
                                ui.add(
                                    egui::Label::new(
                                        RichText::new(format!("{} #{}", r.chain, r.number)).strong(),
                                    )
                                    .wrap_mode(egui::TextWrapMode::Extend),
                                );
                                if deleted {
                                    ui.colored_label(danger(ui), RichText::new(l.t("待删除", "deleting")).size(11.5).strong());
                                } else if replaced {
                                    ui.colored_label(warn(ui), RichText::new(l.t("待修改", "edited")).size(11.5).strong());
                                }
                            });
                            statistic(ui, self.stats.stat(&r.chain, r.number));
                            let tgt = if r.target.is_empty() {
                                "CUSTOM"
                            } else {
                                r.target.as_str()
                            };
                            badge(ui, tgt, target_color(ui, &r.target));
                            ui.label(if shown.proto.is_empty() {
                                l.t("全部", "all")
                            } else {
                                shown.proto.as_str()
                            });
                            ui.monospace(interfaces(&shown.input, &shown.output));
                            ui.monospace(endpoint(&shown.src, &shown.sport));
                            ui.monospace(endpoint(&shown.dst, &shown.dport));
                            let to_text = if shown.to.is_empty() {
                                if shown.advanced { "—".to_owned() } else { "*".to_owned() }
                            } else {
                                shown.to.clone()
                            };
                            ui.monospace(to_text);
                            ui.label(if shown.advanced {
                                short(&shown.spec, 62)
                            } else {
                                short(&shown.comment, 36)
                            })
                            .on_hover_text(&shown.spec);
                            ui.end_row();
                        }
                    });
            });

        if visible == 0 {
            let filters_active = !query.is_empty()
                || !self.filter_chain.is_empty()
                || !self.filter_proto.is_empty()
                || self.filter_target != 0;
            ui.add_space(14.);
            ui.vertical_centered(|ui| {
                if self.rows.is_empty() && !filters_active {
                    ui.label(RichText::new(l.t("该表暂无规则", "This table has no rules yet")).strong());
                    ui.weak(l.t(
                        "使用上方按钮新增规则，加入队列后统一预览并应用。",
                        "Use the buttons above to stage a new rule, then preview and apply the batch.",
                    ));
                } else {
                    ui.label(RichText::new(l.t("没有匹配的规则", "No matching rules")).strong());
                    if filters_active && ui.button(l.t("清除过滤条件", "Clear filters")).clicked() {
                        clear_filters = true;
                    }
                }
            });
        }

        if clear_filters {
            self.search.clear();
            self.filter_chain.clear();
            self.filter_proto.clear();
            self.filter_target = 0;
        }
        if let Some((dnat, snat)) = edit_pair_now {
            self.open_pair_edit(&dnat, &snat);
        }
        if let Some((dnat, snat)) = delete_pair_now {
            self.stage_pair_delete(&dnat, &snat);
        }
        if let Some(r) = edit_now {
            self.open_edit(&r);
        }
        if let Some(r) = delete_now {
            self.stage_delete(&r);
        }

        if !self.batch.is_empty() {
            self.batch_tray(ui);
        }
    }

    fn batch_tray(&mut self, ui: &mut Ui) {
        let l = self.prefs;
        let mut remove = None;
        let mut apply_now = false;
        let mut clear = false;
        let mut edit_add: Option<(usize, Draft)> = None;
        let tray_fill = mix(ui.visuals().panel_fill, warn(ui), if l.dark { 0.07 } else { 0.10 });
        egui::Frame::new()
            .fill(tray_fill)
            .stroke(Stroke::new(1.0_f32, with_alpha(warn(ui), 0.48)))
            .corner_radius(12)
            .inner_margin(12)
            .show(ui, |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.colored_label(
                        warn(ui),
                        RichText::new(format!(
                            "⚡ {} {}",
                            self.batch.len(),
                            l.t("项待应用变更", "staged changes")
                        ))
                        .strong(),
                    );
                    if self.batch.add_count() > 0 {
                        pill(ui, format!("+{} {}", self.batch.add_count(), l.t("新增", "add")), accent(ui));
                    }
                    if self.batch.replace_count() > 0 {
                        pill(ui, format!("~{} {}", self.batch.replace_count(), l.t("修改", "edit")), warn(ui));
                    }
                    if self.batch.delete_count() > 0 {
                        pill(ui, format!("-{} {}", self.batch.delete_count(), l.t("删除", "delete")), danger(ui));
                    }
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui
                            .add_enabled(!self.stale, egui::Button::new(l.t("清空", "Clear")))
                            .clicked()
                        {
                            clear = true;
                        }
                        if ui
                            .add_enabled(
                                !self.stale,
                                egui::Button::new(
                                    RichText::new(format!(
                                        "{} ({})  Ctrl+Enter",
                                        l.t("预览并应用", "Preview & apply"),
                                        self.batch.len()
                                    ))
                                    .strong()
                                    .color(Color32::WHITE),
                                )
                                .fill(rgb(0x2f63d9)),
                            )
                            .clicked()
                        {
                            apply_now = true;
                        }
                    });
                });
                ui.add_space(2.);
                egui::ScrollArea::vertical()
                    .id_salt("batch-list")
                    .max_height(118.)
                    .show(ui, |ui| {
                        for (idx, change) in self.batch.changes().iter().enumerate() {
                            ui.horizontal(|ui| {
                                let (kind, color) = match change {
                                    Change::Add(_) => (l.t("新增", "ADD"), accent(ui)),
                                    Change::Replace { .. } => (l.t("修改", "EDIT"), warn(ui)),
                                    Change::Delete(_) => (l.t("删除", "DEL"), danger(ui)),
                                };
                                badge(ui, kind, color);
                                match change {
                                    Change::Add(rule) => {
                                        let text = format!("{} · {}", rule.chain, rule.rendered_spec());
                                        ui.monospace(short(&text, 92)).on_hover_text(&text);
                                    }
                                    Change::Delete(rule) => {
                                        let text = format!("{} #{} · {}", rule.chain, rule.number, rule.spec);
                                        ui.monospace(short(&text, 92)).on_hover_text(&text);
                                    }
                                    Change::Replace { original, updated } => {
                                        ui.monospace(RichText::new(short(&original.spec, 34)).strikethrough().weak())
                                            .on_hover_text(&original.spec);
                                        ui.label("→");
                                        let text = format!(
                                            "{} #{} · {}",
                                            updated.chain,
                                            original.number,
                                            updated.rendered_spec()
                                        );
                                        ui.monospace(short(&text, 60)).on_hover_text(&text);
                                    }
                                }
                                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                    if ui.small_button("×").on_hover_text(l.t("移除这一项", "Remove this change")).clicked() {
                                        remove = Some(idx);
                                    }
                                    if let Change::Add(rule) = change {
                                        if ui
                                            .small_button(l.t("编辑", "Edit"))
                                            .on_hover_text(l.t(
                                                "取回编辑器；取消编辑会丢弃这条新增规则",
                                                "Take back into the editor; cancelling discards this new rule",
                                            ))
                                            .clicked()
                                        {
                                            edit_add = Some((
                                                idx,
                                                Draft {
                                                    rule: rule.clone(),
                                                    original: None,
                                                },
                                            ));
                                        }
                                    }
                                });
                            });
                        }
                    });
            });
        if let Some((idx, draft)) = edit_add {
            // take_add removes the staged addition so it can be edited and staged again.
            let _ = self.batch.take_add(idx);
            self.draft = Some(draft);
            self.error.clear();
        }
        if let Some(idx) = remove {
            self.batch.remove(idx);
            if self.batch.is_empty() {
                self.status = "待应用队列已清空。".into();
            }
        }
        if clear {
            self.batch.clear();
            self.failed = false;
            self.status = "待应用队列已清空。".into();
        }
        if apply_now {
            let action = l.t("预览并应用", "Preview & apply");
            if self.ensure_shell(ui.ctx(), action) {
                self.prepare_batch();
            }
        }
    }

    // ------------------------------------------------------------------ editor

    fn editor_ui(&mut self, ui: &mut Ui) {
        let l = self.prefs;
        let mut submit = false;
        let mut cancel = false;
        let chains = self.chains.clone();
        let error_text = self.error.clone();
        {
            let Some(draft) = self.draft.as_mut() else {
                return;
            };
            let editing = draft.original.is_some();
            let r = &mut draft.rule;
            ui.horizontal_wrapped(|ui| {
                ui.heading(
                    RichText::new(if editing {
                        format!(
                            "{}  /  {} #{}",
                            l.t("编辑规则", "Edit rule"),
                            r.chain,
                            r.number
                        )
                    } else {
                        format!(
                            "{}  /  {}",
                            l.t("新建规则", "New rule"),
                            if r.target.is_empty() {
                                l.t("自定义参数", "Custom arguments")
                            } else {
                                &r.target
                            }
                        )
                    })
                    .size(24.)
                    .strong(),
                );
                ui.add_space(4.);
                pill(ui, l.t("仅暂存 · 不立即执行", "Staged only · nothing runs yet").to_owned(), warn(ui));
            });
            ui.add_space(2.);
            if editing {
                ui.horizontal_wrapped(|ui| {
                    ui.weak(l.t("原规则：", "Current:"));
                    ui.monospace(RichText::new(short(&draft.original.as_ref().unwrap().spec, 110)).weak())
                        .on_hover_text(&draft.original.as_ref().unwrap().spec);
                });
            }
            ui.separator();
            egui::ScrollArea::vertical()
                .id_salt("editor-scroll")
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    egui::Grid::new("fields")
                        .spacing([24., 10.])
                        .show(ui, |ui| {
                            ui.label(l.t("规则链", "Chain"));
                            ui.add_enabled_ui(!editing, |ui| {
                                egui::ComboBox::from_id_salt("chain")
                                    .width(220.)
                                    .selected_text(&r.chain)
                                    .show_ui(ui, |ui| {
                                        for c in &chains {
                                            ui.selectable_value(&mut r.chain, c.clone(), c);
                                        }
                                    });
                            });
                            ui.end_row();
                            if !r.advanced {
                                ui.label(l.t("协议", "Protocol"));
                                ui.horizontal(|ui| {
                                    for p in ["", "tcp", "udp", "icmp"] {
                                        ui.selectable_value(
                                            &mut r.proto,
                                            p.into(),
                                            if p.is_empty() { l.t("全部", "All") } else { p },
                                        );
                                    }
                                });
                                ui.end_row();
                                field(ui, l.t("源 IP / CIDR", "Source IP / CIDR"), &mut r.src, l.t("任意", "Any"));
                                field(ui, l.t("源端口", "Source port"), &mut r.sport, "1024:65535");
                                field(ui, l.t("目的 IP / CIDR", "Destination IP / CIDR"), &mut r.dst, l.t("任意", "Any"));
                                field(ui, l.t("目的端口", "Destination port"), &mut r.dport, "443");
                                if r.chain != "POSTROUTING" && r.chain != "OUTPUT" {
                                    field(ui, l.t("入接口", "Input interface"), &mut r.input, "eth0");
                                }
                                if r.chain != "PREROUTING" && r.chain != "INPUT" {
                                    field(ui, l.t("出接口", "Output interface"), &mut r.output, "eth1");
                                }
                                field(
                                    ui,
                                    if r.target == "SNAT" {
                                        l.t("转换源地址", "Translated source")
                                    } else {
                                        l.t("转换目的地址", "Translated destination")
                                    },
                                    &mut r.to,
                                    l.t("IPv4 或 IPv4:端口", "IPv4 or IPv4:port"),
                                );
                                field(ui, l.t("备注", "Comment"), &mut r.comment, l.t("可选", "Optional"));
                            }
                        });
                    if r.advanced {
                        ui.add_space(4.);
                        ui.label(l.t(
                            "规则参数（不含 iptables、表、操作和链名）",
                            "Rule arguments only (omit iptables, table, operation and chain)",
                        ));
                        ui.add(
                            egui::TextEdit::singleline(&mut r.spec)
                                .desired_width(f32::INFINITY)
                                .hint_text(l.t(
                                    "-p tcp --dport 443 -j DNAT --to-destination 10.0.0.2:8443",
                                    "-p tcp --dport 443 -j ACCEPT",
                                )),
                        );
                        ui.weak(l.t(
                            "参数会逐个加引号后交给 sudo iptables；备注和 $() 不会被本地 shell 展开。",
                            "Arguments are quoted individually for sudo iptables; comments and $() are never expanded locally.",
                        ));
                    }
                });
            ui.add_space(4.);
            if !error_text.is_empty() {
                egui::Frame::new()
                    .fill(with_alpha(danger(ui), 0.10))
                    .stroke(Stroke::new(1.0_f32, with_alpha(danger(ui), 0.4)))
                    .corner_radius(8)
                    .inner_margin(9)
                    .show(ui, |ui| {
                        ui.colored_label(danger(ui), l.message(&error_text));
                    });
            }
            ui.add_space(4.);
            ui.horizontal(|ui| {
                submit = primary(ui, l.t("加入待应用队列", "Stage change"));
                cancel = ui.button(l.t("取消", "Cancel")).clicked();
            });
            ui.weak(l.t(
                "加入队列不会执行任何命令。回到列表点击「预览并应用」，核对全部 sudo 命令并确认后才会执行。",
                "Staging runs nothing. Return to the list, choose Preview & apply, review every sudo command and confirm.",
            ));
        }
        if cancel {
            self.draft = None;
            self.error.clear();
        }
        if submit {
            if let Some(draft) = self.draft.clone() {
                if self.queue_draft(draft) {
                    self.draft = None;
                }
            }
        }
    }

    // ------------------------------------------------------------------ paired NAT editor

    fn pair_editor_ui(&mut self, ui: &mut Ui) {
        let l = self.prefs;
        let mut submit = false;
        let mut cancel = false;
        let error_text = self.error.clone();
        {
            let Some(draft) = self.pair_draft.as_mut() else {
                return;
            };
            let editing = draft.original.is_some();
            ui.horizontal_wrapped(|ui| {
                ui.heading(
                    RichText::new(if editing {
                        l.t("编辑成对规则", "Edit NAT pair")
                    } else {
                        l.t("新建成对规则", "New NAT pair")
                    })
                    .size(24.)
                    .strong(),
                );
                ui.add_space(4.);
                badge(ui, "DNAT · PREROUTING", target_color(ui, "DNAT"));
                badge(ui, "SNAT · POSTROUTING", target_color(ui, "SNAT"));
                pill(ui, l.t("同时暂存 2 条 · 不立即执行", "Both staged · nothing runs yet").to_owned(), warn(ui));
            });
            ui.add_space(2.);
            ui.weak(l.t(
                "适用于“指定源 IP 访问外部地址:端口 → 映射到内部主机:端口，并为该源 IP 的回程流量做 SNAT”的成对规则。",
                "For a source-specific port forward: external VIP:port → internal host:port, plus the return SNAT for that same source.",
            ));
            if editing {
                if let Some((dnat, snat)) = &draft.original {
                    ui.horizontal_wrapped(|ui| {
                        ui.weak(l.t("原规则：", "Current:"));
                        ui.monospace(RichText::new(short(&dnat.spec, 58)).weak())
                            .on_hover_text(&dnat.spec);
                        ui.label("+");
                        ui.monospace(RichText::new(short(&snat.spec, 58)).weak())
                            .on_hover_text(&snat.spec);
                    });
                }
            }
            ui.separator();
            egui::ScrollArea::both()
                .id_salt("pair-editor-scroll")
                .max_height((ui.available_height() - 96.0).max(160.0))
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    egui::Grid::new("pair-fields")
                        .num_columns(4)
                        // Fixed minimum columns keep the editable fields at full width while
                        // the last column absorbs any extra space on wide windows.
                        .min_col_width(200.)
                        .spacing([18., 9.])
                        .show(ui, |ui| {
                            ui.label(l.t("协议", "Protocol"));
                            ui.horizontal(|ui| {
                                for p in ["tcp", "udp"] {
                                    ui.selectable_value(&mut draft.form.proto, p.into(), p);
                                }
                            });
                            field_cell(
                                ui,
                                l.t("备注（两条规则共用，可选）", "Comment (shared, optional)"),
                                &mut draft.form.comment,
                                l.t("可选", "Optional"),
                                200.,
                            );
                            ui.end_row();
                            field_cell(
                                ui,
                                l.t("源 IP / CIDR（客户端）", "Source IP / CIDR (client)"),
                                &mut draft.form.src,
                                "103.236.56.202",
                                200.,
                            );
                            field_cell(
                                ui,
                                l.t("外部目的 IP（映射入口 VIP）", "External destination IP (VIP)"),
                                &mut draft.form.vip,
                                "122.9.62.176",
                                200.,
                            );
                            ui.end_row();
                            field_cell(
                                ui,
                                l.t("外部端口", "External port"),
                                &mut draft.form.ext_port,
                                "51001",
                                200.,
                            );
                            field_cell(
                                ui,
                                l.t("内部主机 IP", "Internal host IP"),
                                &mut draft.form.internal_ip,
                                "172.29.10.246",
                                200.,
                            );
                            ui.end_row();
                            field_cell(
                                ui,
                                l.t("内部端口", "Internal port"),
                                &mut draft.form.int_port,
                                "2307",
                                200.,
                            );
                            field_cell(
                                ui,
                                l.t("SNAT 源地址（回程）", "SNAT to-source (return)"),
                                &mut draft.form.snat_to,
                                "192.168.252.114",
                                200.,
                            );
                            ui.end_row();
                            field_cell(
                                ui,
                                l.t("DNAT 入接口（可选）", "DNAT input interface (optional)"),
                                &mut draft.form.in_iface,
                                l.t("留空或如 eth0", "Blank or e.g. eth0"),
                                200.,
                            );
                            field_cell(
                                ui,
                                l.t("SNAT 出接口（可选）", "SNAT output interface (optional)"),
                                &mut draft.form.out_iface,
                                l.t("留空或如 eth0", "Blank or e.g. eth0"),
                                200.,
                            );
                            ui.end_row();
                        });
                    ui.add_space(6.);
                    let preview = build_pair(&draft.form);
                    egui::Frame::new()
                        .fill(rgb(0x081120))
                        .stroke(Stroke::new(1.0_f32, with_alpha(rgb(0x8be9ff), 0.22)))
                        .corner_radius(10)
                        .inner_margin(12)
                        .show(ui, |ui| {
                            ui.set_min_width(ui.available_width());
                            ui.colored_label(
                                rgb(0x79ead5),
                                l.t(
                                    "将生成的两条命令（确认后会在交互 Shell 窗口内通过 sudo 执行）",
                                    "The two commands that will run in the interactive Shell under sudo after confirmation",
                                ),
                            );
                            ui.add_space(4.);
                            match &preview {
                                Ok((dnat, snat)) => {
                                    let down = dnat.action("nat", false).unwrap_or_default();
                                    let sup = snat.action("nat", false).unwrap_or_default();
                                    ui.label(
                                        RichText::new(format!("sudo {down}"))
                                            .monospace()
                                            .color(rgb(0xd9e9ff)),
                                    );
                                    ui.label(
                                        RichText::new(format!("sudo {sup}"))
                                            .monospace()
                                            .color(rgb(0xd9e9ff)),
                                    );
                                }
                                Err(e) => {
                                    ui.colored_label(rgb(0xffd479), l.message(e));
                                }
                            }
                        });
                    if !error_text.is_empty() {
                        ui.add_space(6.);
                        egui::Frame::new()
                            .fill(with_alpha(danger(ui), 0.10))
                            .stroke(Stroke::new(1.0_f32, with_alpha(danger(ui), 0.4)))
                            .corner_radius(8)
                            .inner_margin(9)
                            .show(ui, |ui| {
                                ui.colored_label(danger(ui), l.message(&error_text));
                            });
                    }
                });
            ui.add_space(6.);
            ui.horizontal(|ui| {
                let submit_label = if editing {
                    l.t("暂存成对修改（DNAT + SNAT）", "Stage pair changes (DNAT + SNAT)")
                } else {
                    l.t("加入待应用队列（DNAT + SNAT）", "Stage NAT pair (DNAT + SNAT)")
                };
                submit = primary(ui, submit_label);
                cancel = ui.button(l.t("取消", "Cancel")).clicked();
            });
            ui.weak(l.t(
                "成对创建、成对修改、成对删除；加入队列不会执行任何命令，回到列表点击「预览并应用」并确认后才在交互 Shell 中执行。",
                "Pairs are created, edited and deleted together. Staging runs nothing; return to the list, preview and apply, and confirm before anything runs in the interactive Shell.",
            ));
        }
        if cancel {
            self.pair_draft = None;
            self.error.clear();
        }
        if submit {
            if let Some(draft) = self.pair_draft.clone() {
                if self.queue_pair_draft(draft) {
                    self.pair_draft = None;
                }
            }
        }
    }

    // ------------------------------------------------------------------ confirmation

    fn confirm_ui(&mut self, ui: &mut Ui, ctx: &egui::Context) {
        let l = self.prefs;
        let mut run = false;
        let mut back = false;
        {
            let Some((task, req)) = &self.pending else {
                return;
            };
            let task = *task;
            let batch_len = self.batch.len();
            ui.horizontal_wrapped(|ui| {
                ui.heading(
                    RichText::new(match task {
                        Task::Read => l.t("执行前确认 · 读取规则", "Review · Load rules"),
                        Task::Write => l.t("执行前确认 · 批量应用", "Review · Apply batch"),
                        Task::Save => l.t("执行前确认 · 持久化保存", "Review · Save persistently"),
                    })
                    .size(24.)
                    .strong(),
                );
                ui.add_space(4.);
                badge(ui, &format!("{}@{}:{}", self.conn.user, self.conn.host, self.conn.port), accent(ui));
                badge(ui, l.t("直接输入 sudo", "typed with sudo"), warn(ui));
            });
            ui.add_space(4.);
            egui::Frame::new()
                .fill(with_alpha(accent(ui), 0.08))
                .stroke(Stroke::new(1.0_f32, with_alpha(accent(ui), 0.38)))
                .corner_radius(8)
                .inner_margin(9)
                .show(ui, |ui| {
                    ui.colored_label(
                        accent(ui),
                        RichText::new(l.t(
                            "▶ 在交互 Shell 中直接输入 sudo 命令 · 不会另开 SSH 连接",
                            "▶ The sudo commands are typed directly into the interactive Shell · no separate SSH connection",
                        ))
                        .strong(),
                    );
                    ui.label(l.t(
                        "确认后将切到「交互 Shell」，像手工输入一样逐行输入下面的 sudo iptables 命令（没有包装脚本或标记命令）。请先完成登录（含 OTP / 堡垒机资产选择）并停在目标 Linux 主机的提示符；如 sudo 要求密码，直接在终端中输入。",
                        "After confirming, the window switches to the interactive Shell and types the sudo iptables lines below one by one, as a user would (no wrapper script or marker commands). Log in first (including OTP / bastion asset selection) and wait for the target host prompt. If sudo asks for a password, type it directly in the terminal.",
                    ));
                });
            ui.add_space(4.);

            match task {
                Task::Read => {
                    ui.label(l.t(
                        "直接输入 sudo iptables -t <表> -L -vn --line 查看当前表（数据包 / 字节计数、行号），并输入 sudo iptables -t <表> -S 获取用于编辑和导出的精确规则；不修改服务器。如 sudo 要求密码请在终端输入。",
                        "Types sudo iptables -t <table> -L -vn --line for the table view (packet/byte counters, line numbers) and sudo iptables -t <table> -S for exact rule specs used by editing and export. Nothing is changed. Enter the sudo password in the terminal if asked.",
                    ));
                    if !self.batch.is_empty() {
                        egui::Frame::new()
                            .fill(with_alpha(warn(ui), 0.09))
                            .stroke(Stroke::new(1.0_f32, with_alpha(warn(ui), 0.4)))
                            .corner_radius(8)
                            .inner_margin(9)
                            .show(ui, |ui| {
                                ui.colored_label(warn(ui), if l.english {
                                    format!("Confirming this read discards {batch_len} staged change(s).")
                                } else {
                                    format!("确认读取将丢弃当前待应用的 {batch_len} 项变更。返回可保留队列。")
                                });
                            });
                    }
                }
                Task::Save => {
                    ui.label(l.t(
                        "直接输入持久化保存命令：Debian 11+ 为 sudo netfilter-persistent save，RHEL 7+ 为 sudo service iptables save。如 sudo 要求密码请在终端输入。",
                        "Types the persistence command directly: sudo netfilter-persistent save on Debian 11+, sudo service iptables save on RHEL 7+. Enter the sudo password in the terminal if asked.",
                    ));
                    if let Some(system) = self.system {
                        ui.add_space(2.);
                        ui.horizontal_wrapped(|ui| {
                            ui.strong(system.label());
                            ui.colored_label(blue(ui), "→");
                            ui.monospace(system.save_command());
                        });
                    }
                }
                Task::Write => {
                    ui.label(if l.english {
                        format!("{} sudo iptables command(s) will be typed directly into the interactive Shell, one line at a time. If sudo asks for a password, type it in the terminal; the remaining commands wait for the prompt. Execution stops if sudo or iptables reports an error.", batch_len)
                    } else {
                        format!("{batch_len} 条 sudo iptables 命令将逐行直接输入交互 Shell；如 sudo 要求密码，请在终端中输入，之后的命令会等待提示符再继续。若 sudo 或 iptables 报错，将停止执行剩余命令。")
                    });
                    ui.add_space(4.);
        let diff_height = (self
            .batch
            .changes()
            .iter()
            .map(|c| if matches!(c, Change::Replace { .. }) { 62.0 } else { 46.0 })
            .sum::<f32>()
            + 14.0)
            .clamp(180.0, 236.0);
                    egui::ScrollArea::vertical()
                        .id_salt("confirm-diff")
                        .max_height(diff_height)
                        .show(ui, |ui| {
                            for change in self.batch.changes() {
                                let (kind, color) = match change {
                                    Change::Add(_) => (l.t("新增", "ADD"), accent(ui)),
                                    Change::Replace { .. } => (l.t("修改", "EDIT"), warn(ui)),
                                    Change::Delete(_) => (l.t("删除", "DEL"), danger(ui)),
                                };
                                egui::Frame::new()
                                    .fill(with_alpha(color, 0.07))
                                    .corner_radius(8)
                                    .inner_margin(8)
                                    .show(ui, |ui| {
                                        ui.horizontal_wrapped(|ui| {
                                            badge(ui, kind, color);
                                            match change {
                                                Change::Add(rule) => {
                                                    let text = format!("{} · {}", rule.chain, rule.rendered_spec());
                                                    ui.monospace(short(&text, 118)).on_hover_text(&text);
                                                }
                                                Change::Delete(rule) => {
                                                    let text = format!("{} #{} · {}", rule.chain, rule.number, rule.spec);
                                                    ui.monospace(short(&text, 118)).on_hover_text(&text);
                                                }
                                                Change::Replace { original, updated } => {
                                                    ui.vertical(|ui| {
                                                        let old = format!("{} #{} · {}", original.chain, original.number, original.spec);
                                                        let new = format!(
                                                            "{} #{} · {}",
                                                            updated.chain,
                                                            original.number,
                                                            updated.rendered_spec()
                                                        );
                                                        ui.monospace(RichText::new(short(&old, 110)).strikethrough().weak())
                                                            .on_hover_text(&old);
                                                        ui.monospace(RichText::new(short(&new, 110)).color(warn(ui)))
                                                            .on_hover_text(&new);
                                                    });
                                                }
                                            }
                                        });
                                    });
                                ui.add_space(2.);
                            }
                        });
                }
            }

            ui.add_space(4.);
            ui.colored_label(
                if l.dark { rgb(0x8fa8c8) } else { rgb(0x5b6b82) },
                l.t(
                    "将在交互 Shell 中逐行直接输入以下 sudo 命令（不会执行任何其他包装命令）：",
                    "These direct sudo commands are typed into the interactive Shell, one line at a time (no wrapper commands):",
                ),
            );
            let shown = req.preview();
            let preview_height = (ui.available_height() - 110.0).clamp(80.0, 300.0);
            egui::Frame::new()
                .fill(rgb(0x081120))
                .stroke(Stroke::new(1.0_f32, with_alpha(rgb(0x8be9ff), 0.22)))
                .corner_radius(10)
                .inner_margin(14)
                .show(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    ui.horizontal(|ui| {
                        ui.colored_label(rgb(0x79ead5), format!("{}:{}", self.conn.host, self.conn.port));
                        ui.colored_label(rgb(0xffd479), l.t("直接输入", "typed"));
                        if task == Task::Write {
                            ui.colored_label(rgb(0xc2a8ff), format!("batch · {batch_len}"));
                        }
                        if ui
                            .small_button(l.t("复制命令", "Copy commands"))
                            .on_hover_text(l.t(
                                "复制将直接输入交互 Shell 的全部 sudo 命令",
                                "Copy the exact sudo commands typed into the interactive Shell",
                            ))
                            .clicked()
                        {
                            ui.ctx().copy_text(req.command());
                        }
                    });
                    ui.add_space(4.);
                    egui::ScrollArea::both()
                        .id_salt("command-preview")
                        .max_height(preview_height)
                        .show(ui, |ui| {
                            // Wrapping (rather than clipping) keeps every confirmed command visible.
                            ui.label(RichText::new(shown).monospace().color(rgb(0xd9e9ff)));
                        });
                });
            ui.add_space(6.);
            ui.horizontal(|ui| {
                let label = match task {
                    Task::Read => l.t("确认并在 Shell 中读取", "Confirm and read in Shell"),
                    Task::Write => l.t("确认并在 Shell 中执行全部变更", "Confirm and run batch in Shell"),
                    Task::Save => l.t("确认并在 Shell 中保存", "Confirm and save in Shell"),
                };
                run = primary(ui, label);
                back = ui.button(l.t("返回", "Back")).on_hover_text(if task == Task::Write {
                    l.t("返回列表，保留待应用队列", "Return to the list and keep the staged queue")
                } else {
                    l.t("取消本次执行", "Cancel this operation")
                }).clicked();
            });
        }
        if run {
            self.start_pending(ctx);
        } else if back {
            self.pending = None;
            self.status = if l.english {
                "Cancelled before execution.".into()
            } else {
                "已取消，未执行任何命令。".into()
            };
            self.failed = false;
        }
    }

    // ------------------------------------------------------------------ configuration export

    fn export_text(&self) -> String {
        let l = self.prefs;
        let commands = rules::export_commands(self.table, &self.dump);
        let mut text = String::new();
        text.push_str(l.t(
            "# FluxGate iptables 配置命令导出\n",
            "# FluxGate iptables configuration command export\n",
        ));
        text.push_str(&format!(
            "{} {}@{}:{}  {}={}  {}\n",
            l.t("# 目标主机:", "# Host:"),
            self.conn.user,
            self.conn.host,
            self.conn.port,
            l.t("表", "table"),
            self.table,
            if l.english {
                format!("rules={}", self.rows.len())
            } else {
                format!("规则数={}", self.rows.len())
            }
        ));
        text.push_str(l.t(
            "# 逐行在目标主机 shell 中执行可重新添加以下链与规则（只追加，不清空现有规则）。\n",
            "# Run these lines on the target host to re-add the chains and rules below (append only; nothing is flushed).\n",
        ));
        text.push('\n');
        for command in commands {
            text.push_str(&command);
            text.push('\n');
        }
        text
    }

    fn export_ui(&mut self, ui: &mut Ui) {
        let l = self.prefs;
        let text = self.export_text();
        let mut close = false;
        let mut copy = false;
        let mut save = false;
        ui.horizontal_wrapped(|ui| {
            ui.heading(
                RichText::new(l.t("导出配置命令", "Export configuration commands"))
                    .size(24.)
                    .strong(),
            );
            ui.add_space(4.);
            pill(
                ui,
                format!("{} · {}", self.table, l.t("全部链与规则", "all chains and rules")),
                blue(ui),
            );
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.button(l.t("返回列表", "Back to list")).clicked() {
                    close = true;
                }
                if ui.button(l.t("保存为文件…", "Save to file…")).clicked() {
                    save = true;
                }
                if ui
                    .button(RichText::new(l.t("复制全部", "Copy all")).strong())
                    .clicked()
                {
                    copy = true;
                }
            });
        });
        ui.add_space(4.);
        ui.label(l.t(
            "以下命令由当前读取到的规则表生成，每行都是可直接输入的 sudo iptables -t <表> 命令。按顺序逐行执行，可重新创建表中的链与规则（只追加，不会清空现有规则）。",
            "Generated from the loaded table. Every line is a direct sudo iptables -t <table> command; running the lines in order re-creates the chains and rules (append only, nothing is flushed).",
        ));
        ui.weak(l.t(
            "导出内容不会自动执行；可复制后粘贴到交互 Shell，或保存为脚本文件。",
            "Nothing is executed automatically; copy the commands into the interactive Shell or save them as a script.",
        ));
        ui.add_space(6.);
        egui::Frame::new()
            .fill(rgb(0x081120))
            .stroke(Stroke::new(1.0_f32, with_alpha(rgb(0x8be9ff), 0.22)))
            .corner_radius(10)
            .inner_margin(14)
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                egui::ScrollArea::both()
                    .id_salt("export-text")
                    .max_height((ui.available_height() - 12.0).max(120.0))
                    .show(ui, |ui| {
                        ui.add(
                            egui::Label::new(
                                RichText::new(&text).monospace().color(rgb(0xd9e9ff)),
                            )
                            .wrap_mode(egui::TextWrapMode::Extend),
                        );
                    });
            });
        if copy {
            ui.ctx().copy_text(text.clone());
            self.failed = false;
            self.status = l
                .t("已复制导出的配置命令。", "Exported commands copied.")
                .into();
        }
        if save {
            let name = format!(
                "fluxgate-{}-{}.txt",
                self.table,
                sanitize_file_part(&self.conn.host)
            );
            if let Some(path) = rfd::FileDialog::new()
                .set_title(l.t("保存配置命令", "Save configuration commands"))
                .set_file_name(&name)
                .save_file()
            {
                match std::fs::write(&path, text.as_bytes()) {
                    Ok(()) => {
                        self.failed = false;
                        self.status = format!(
                            "{}{}",
                            l.t("已保存配置命令：", "Saved configuration commands: "),
                            path.display()
                        );
                    }
                    Err(e) => {
                        self.failed = true;
                        self.status = format!(
                            "{}: {e}",
                            l.t("保存配置文件失败", "Could not save the file")
                        );
                    }
                }
            }
        }
        if close {
            self.export_open = false;
            self.view_seen = u8::MAX;
        }
    }
}

impl eframe::App for Desk {
    fn update(&mut self, ctx: &egui::Context, _: &mut eframe::Frame) {
        // Confirmed commands run inside the interactive shell session, not in a separate
        // SSH process. Poll for their captured result here.
        if let Some(task) = self.exec_task {
            let outcome = match self.terminal.as_mut() {
                Some(shell) => {
                    shell.pump();
                    shell.take_exec_outcome()
                }
                None => Some(Err("交互 Shell 已关闭，命令未完成。".to_string())),
            };
            if let Some(outcome) = outcome {
                self.exec_task = None;
                self.finish_shell(task, outcome);
            } else {
                // Keep the interactive Shell visible while the command is running.
                self.workspace = 1;
            }
        }

        let previous = self.prefs;
        let time = self.anim_time(ctx);
        egui::TopBottomPanel::top("toolbar")
            .exact_height(66.)
            .frame(
                egui::Frame::new()
                    .fill(ctx.style().visuals.panel_fill)
                    .inner_margin(egui::Margin::symmetric(20, 0)),
            )
            .show(ctx, |ui| {
                self.prefs
                    .header(ui, &mut self.workspace, self.exec_task.is_some(), time);
                let rect = ui.max_rect();
                let line = ctx.style().visuals.window_stroke.color;
                ui.painter()
                    .hline(rect.x_range(), rect.bottom(), Stroke::new(1.0_f32, line));
                if self.prefs.motion {
                    appearance::shimmer(
                        ui.painter(),
                        rect.left(),
                        rect.right(),
                        rect.bottom(),
                        ctx.style().visuals.selection.stroke.color,
                        time,
                    );
                }
            });
        let l = self.prefs;
        if self.exec_task.is_some() {
            // The interactive Shell must stay visible while a confirmed command runs in it.
            self.workspace = 1;
        }
        if previous != l {
            l.apply(ctx);
            self.save_error = l.save().is_err();
            ctx.request_repaint();
        }

        egui::TopBottomPanel::bottom("status")
            .frame(
                egui::Frame::new()
                    .fill(ctx.style().visuals.panel_fill)
                    .inner_margin(egui::Margin::symmetric(20, 9)),
            )
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    let pulse = if self.prefs.motion {
                        0.55 + 0.45 * (time * 3.2).sin()
                    } else {
                        1.0
                    };
                    let dot = if self.failed { danger(ui) } else { accent(ui) };
                    ui.colored_label(dot.gamma_multiply(pulse), RichText::new("●").size(10.));
                    let height = if self.failed { 76.0 } else { 44.0 };
                    egui::ScrollArea::vertical()
                        .id_salt("status-text")
                        .max_height(height)
                        .show(ui, |ui| {
                            let msg = l.message(&self.status);
                            ui.colored_label(if self.failed { danger(ui) } else { accent(ui) }, msg);
                            if self.save_error {
                                ui.colored_label(
                                    danger(ui),
                                    l.t("无法保存外观设置", "Could not save appearance settings."),
                                );
                            }
                        });
                    if !self.batch.is_empty() {
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            pill(ui, format!("{} {}", self.batch.len(), l.t("项待应用", "staged")), warn(ui));
                        });
                    }
                });
            });

        egui::SidePanel::left("connection")
            .exact_width(286.)
            .frame(
                egui::Frame::new()
                    .fill(ctx.style().visuals.panel_fill)
                    .inner_margin(16),
            )
            .resizable(false)
            .show(ctx, |ui| {
                ui.add_enabled_ui(
                    self.pending.is_none()
                        && self.exec_task.is_none()
                        && self.draft.is_none()
                        && self.pair_draft.is_none()
                        && !self.export_open,
                    |ui| {
                        egui::ScrollArea::vertical()
                            .id_salt("sidebar-scroll")
                            .show(ui, |ui| self.sidebar(ui));
                    },
                );
            });

        egui::CentralPanel::default()
            .frame(
                egui::Frame::new()
                    .fill(if l.dark { rgb(0x0b1426) } else { rgb(0xedf3fb) })
                    .inner_margin(18),
            )
            .show(ctx, |ui| {
                appearance::ambient(ui, time);
                let tag = self.view_tag();
                if tag != self.view_seen {
                    self.view_seen = tag;
                    self.view_start = time;
                }
                let progress = if self.prefs.motion {
                    ((time - self.view_start) / 0.24).clamp(0.0, 1.0)
                } else {
                    1.0
                };
                let eased = 1.0 - (1.0 - progress).powi(3);
                ui.add_space((1.0 - eased) * 14.0);
                ui.set_opacity(0.2 + 0.8 * eased);
                card(ui).show(ui, |ui| {
                    ui.set_min_size(ui.available_size());
                    if self.workspace == 1 {
                        self.shell_ui(ui, time);
                        return;
                    }
                    if self.pending.is_some() {
                        self.confirm_ui(ui, ctx);
                        return;
                    }
                    if self.pair_draft.is_some() {
                        self.pair_editor_ui(ui);
                        return;
                    }
                    if self.draft.is_some() {
                        self.editor_ui(ui);
                        return;
                    }
                    if self.export_open {
                        self.export_ui(ui);
                        return;
                    }
                    self.list_ui(ui, time);
                });
                if progress < 1.0 {
                    ctx.request_repaint_after(std::time::Duration::from_millis(16));
                }
            });

        if self.exec_task.is_some() {
            // Poll shell output/timeouts while a confirmed command is running.
            ctx.request_repaint_after(std::time::Duration::from_millis(80));
        }
        if self.prefs.motion && ctx.input(|i| i.focused) {
            // Keep the ambient hero animations running at a calm ~30 fps.
            ctx.request_repaint_after(std::time::Duration::from_millis(33));
        }
    }
}

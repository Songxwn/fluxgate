#![cfg_attr(windows, windows_subsystem = "windows")]

mod appearance;
mod askpass;
mod batch;
mod remote;
mod rules;
mod sessions;
mod shell;

use appearance::{accent, blue, card, danger, rgb, violet, warn, with_alpha, Preferences};
use batch::{Batch, Change};
use eframe::egui::{self, Color32, RichText, Stroke, Ui};
use remote::{Auth, Connection, Mode, Request};
use rules::{Rule, System};
use sessions::{Profile, Sessions, TABLES};
use shell::Shell;
use std::sync::mpsc::{self, Receiver};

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
        desk.snapshot = "-P PREROUTING ACCEPT\n".into();
        desk.loaded = true;
        desk
    }

    #[test]
    fn staged_edits_build_a_single_guarded_sudo_request() {
        let mut desk = loaded_desk();
        desk.conn.host = "example.org".into();
        desk.conn.user = "ops".into();
        let mut edited = desk.rows[0].clone();
        edited.dport = "8443".into();
        edited.to = "10.0.0.3:9443".into();
        assert!(desk.batch.queue_edit(desk.rows[0].clone(), edited).unwrap());
        assert!(desk.batch.toggle_delete(&desk.rows[1]).unwrap());
        let script = desk.batch.script("nat", &desk.snapshot).unwrap();
        let request = desk.conn.request(script).unwrap();
        assert_eq!(request.preview().lines().count(), 2);
        assert!(request.preview().contains("-R PREROUTING 1 "));
        assert!(request.preview().contains("-D POSTROUTING -s 10.0.0.0/24 -o eth0 -j SNAT"));
        assert!(request.preview().contains("--to-source 198.51.100.10"));
        assert!(request.command().starts_with("sudo -n /bin/sh -ec "));
        assert!(request.full_preview().contains("sha256sum"));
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
        assert!(desk.pending.is_none() && desk.running.is_none());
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
    if std::env::var_os("FLUXGATE_ASKPASS").as_deref() == Some(std::ffi::OsStr::new("1")) {
        return askpass::run();
    }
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
    const SAMPLE: &str = "-P PREROUTING ACCEPT\n-P INPUT ACCEPT\n-P OUTPUT ACCEPT\n-P POSTROUTING ACCEPT\n\
-A PREROUTING -p tcp -m tcp --dport 443 -j DNAT --to-destination 10.20.0.11:8443\n\
-A PREROUTING -p tcp -m tcp --dport 80 -j DNAT --to-destination 10.20.0.12:8080\n\
-A PREROUTING -p udp -m udp --dport 51820 -j DNAT --to-destination 10.20.0.5:51820\n\
-A PREROUTING -s 198.51.100.0/24 -j RETURN\n\
-A POSTROUTING -s 10.20.0.0/24 -o eth0 -j SNAT --to-source 203.0.113.10\n\
-A POSTROUTING -s 10.20.8.0/24 -o eth0 -j SNAT --to-source 203.0.113.20\n\
-A POSTROUTING -j MASQUERADE\n";
    let (chains, rows) = rules::parse(SAMPLE).unwrap();
    let mut desk = Desk::new(Sessions::default(), prefs);
    desk.conn.host = "203.0.113.10".into();
    desk.conn.user = "ops".into();
    desk.chains = chains;
    desk.rows = rows;
    desk.detected = Some(System::Debian);
    desk.system = Some(System::Debian);
    desk.loaded = true;
    desk.snapshot = SAMPLE.into();
    let mut edited = desk.rows[5].clone();
    edited.to = "203.0.113.25".into();
    edited.comment = "db replicas".into();
    desk.batch.queue_edit(desk.rows[5].clone(), edited).unwrap();
    desk.batch.toggle_delete(&desk.rows[1]).unwrap();
    let mut added = Rule::new("SNAT");
    added.src = "10.20.99.0/24".into();
    added.output = "eth0".into();
    added.to = "203.0.113.99".into();
    added.comment = "lab uplink".into();
    desk.batch.queue_new(added).unwrap();
    desk.status = "演示模式：示例规则只保存在内存中，不会连接任何服务器。".into();
    match std::env::var("FLUXGATE_DEMO_VIEW").as_deref() {
        Ok("editor") => {
            let rule = desk.rows[2].clone();
            desk.open_edit(&rule);
        }
        Ok("confirm") => desk.prepare_batch(),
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

#[derive(Clone, Copy, PartialEq)]
enum Task {
    Read,
    Write,
    Save,
}

type Output = Result<std::process::Output, String>;

#[derive(Clone)]
struct Draft {
    rule: Rule,
    original: Option<Rule>,
}

struct Desk {
    sessions: Sessions,
    password: zeroize::Zeroizing<String>,
    prefs: Preferences,
    save_error: bool,
    conn: Connection,
    table: &'static str,
    workspace: usize,
    detected: Option<System>,
    system: Option<System>,
    snapshot: String,
    chains: Vec<String>,
    rows: Vec<Rule>,
    search: String,
    filter_target: u8,
    filter_chain: String,
    filter_proto: String,
    draft: Option<Draft>,
    batch: Batch,
    error: String,
    pending: Option<(Task, Request)>,
    running: Option<(Task, Receiver<Output>)>,
    status: String,
    show_full: bool,
    loaded: bool,
    stale: bool,
    failed: bool,
    view_seen: u8,
    view_start: f32,
    terminal: Option<Shell>,
}

impl Desk {
    fn new(sessions: Sessions, prefs: Preferences) -> Self {
        Self {
            sessions,
            password: Default::default(),
            prefs,
            save_error: false,
            conn: Connection {
                port: "22".into(),
                ..Default::default()
            },
            table: "nat",
            workspace: 0,
            detected: None,
            system: None,
            snapshot: String::new(),
            chains: Vec::new(),
            rows: Vec::new(),
            search: String::new(),
            filter_target: 0,
            filter_chain: String::new(),
            filter_proto: String::new(),
            draft: None,
            batch: Batch::default(),
            error: String::new(),
            pending: None,
            running: None,
            status: "填写连接信息，点击「读取规则」并确认命令。".into(),
            show_full: false,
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

fn primary_wide(ui: &mut Ui, label: &str) -> bool {
    ui.add_sized(
        [ui.available_width(), 38.],
        egui::Button::new(RichText::new(label).strong().color(Color32::WHITE)).fill(rgb(0x3d6df2)),
    )
    .clicked()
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
        addr.to_owned()
    };
    if !port.is_empty() {
        text.push(':');
        text.push_str(port);
    }
    text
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
        } else if self.running.is_some() {
            1
        } else if self.pending.is_some() {
            2
        } else if self.draft.is_some() {
            5
        } else {
            6
        }
    }

    fn clear_rules(&mut self) {
        self.system = None;
        self.detected = None;
        self.loaded = false;
        self.stale = false;
        self.snapshot.clear();
        self.chains.clear();
        self.rows.clear();
        self.draft = None;
        self.batch.clear();
        self.error.clear();
        self.filter_chain.clear();
        self.filter_proto.clear();
        self.filter_target = 0;
    }

    fn prepare(&mut self, task: Task, cmd: String) {
        match self.conn.request(cmd) {
            Ok(req) => {
                self.pending = Some((task, req));
                self.error.clear();
            }
            Err(e) => {
                self.failed = true;
                self.status = e.clone();
                self.error = e;
            }
        }
    }

    fn prepare_read(&mut self) {
        self.prepare(Task::Read, rules::read(self.table));
    }

    fn prepare_save(&mut self) {
        if let Some(system) = self.system {
            self.prepare(Task::Save, system.save());
        }
    }

    fn prepare_batch(&mut self) {
        if self.batch.is_empty() {
            self.status = "没有待应用的变更".into();
            self.failed = true;
            return;
        }
        if self.stale || self.snapshot.is_empty() {
            self.status = "规则已过期，请先刷新并核对后再应用。".into();
            self.failed = true;
            return;
        }
        match self.batch.script(self.table, &self.snapshot) {
            Ok(script) => self.prepare(Task::Write, script),
            Err(e) => {
                self.failed = true;
                self.status = e.clone();
                self.error = e;
            }
        }
    }

    fn start_pending(&mut self, ctx: &egui::Context) {
        let Some((task, request)) = self.pending.take() else {
            return;
        };
        let (tx, rx) = mpsc::channel();
        let ctx = ctx.clone();
        let password = if self.conn.auth == Auth::Password {
            self.password.clone()
        } else {
            Default::default()
        };
        std::thread::spawn(move || {
            let _ = tx.send(request.run(password));
            ctx.request_repaint();
        });
        self.running = Some((task, rx));
        self.status = "正在等待 SSH 返回…".into();
        self.failed = false;
    }

    fn finish(&mut self, task: Task, output: Output) {
        let decoded = output.and_then(|out| {
            let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
            let stdout = String::from_utf8(out.stdout)
                .map_err(|_| "远端输出不是 UTF-8".to_string())?;
            if !out.status.success() {
                let extra = [stderr.trim(), stdout.trim()]
                    .into_iter()
                    .filter(|s| !s.is_empty())
                    .collect::<Vec<_>>()
                    .join("\n");
                return Err(if extra.is_empty() {
                    format!("SSH / 远端命令失败 ({})", out.status)
                } else {
                    format!("SSH / 远端命令失败 ({})\n{extra}", out.status)
                });
            }
            Ok((stdout, stderr))
        });
        self.apply_result(task, decoded);
    }

    fn apply_result(&mut self, task: Task, output: Result<(String, String), String>) {
        let l = self.prefs;
        match task {
            Task::Read => match output {
                Ok((stdout, _stderr)) => {
                    let normalized = stdout.replace("\r\n", "\n");
                    let parsed = rules::split_read(&normalized).and_then(|(system, snapshot)| {
                        let (chains, rows) = rules::parse(snapshot)?;
                        Ok((system, snapshot.to_owned(), chains, rows))
                    });
                    let previous_chain_filter = self.filter_chain.clone();
                    self.clear_rules();
                    match parsed {
                        Ok((system, snapshot, chains, rows)) => {
                            let count = rows.len();
                            let chain_count = chains.len();
                            if !previous_chain_filter.is_empty()
                                && chains.iter().any(|c| c == &previous_chain_filter)
                            {
                                self.filter_chain = previous_chain_filter;
                            }
                            if let Some(system) = system {
                                self.system = Some(system);
                            }
                            self.detected = system;
                            self.chains = chains;
                            self.rows = rows;
                            self.snapshot = snapshot;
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
                Ok((_stdout, stderr)) => {
                    self.failed = false;
                    let path = self
                        .system
                        .map(|s| s.path().to_owned())
                        .unwrap_or_else(|| "/etc/iptables/rules.v4".into());
                    self.status = if l.english {
                        format!("Saved all IPv4 tables to {path}  {stderr}").trim().to_owned()
                    } else {
                        format!("已保存全部 IPv4 表：{path}  {stderr}").trim().to_owned()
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
            (Mode::Direct, l.t("SSH 直连", "Direct SSH")),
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
            l.t("目标主机 / SSH 别名", "Host / SSH alias"),
            &mut self.conn.host,
            "203.0.113.10",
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
            (Auth::Password, l.t("密码 / 动态口令 · 交互输入", "Password / OTP · prompt")),
            (Auth::Key, l.t("私钥文件", "Private key file")),
        ];
        egui::ComboBox::from_id_salt("auth")
            .width(238.)
            .selected_text(methods.iter().find(|(m, _)| *m == self.conn.auth).unwrap().1)
            .show_ui(ui, |ui| {
                for (method, label) in methods {
                    ui.selectable_value(&mut self.conn.auth, method, label);
                }
            });
        if before.0 != self.conn {
            self.password = Default::default();
        }
        match self.conn.auth {
            Auth::Agent => {
                ui.weak(l.t(
                    "使用 SSH Agent / ~/.ssh/config / 默认密钥。",
                    "Uses the SSH agent, ~/.ssh/config or default keys.",
                ));
            }
            Auth::Password => {
                ui.add(
                    egui::TextEdit::singleline(&mut *self.password)
                        .password(true)
                        .desired_width(236.)
                        .hint_text(l.t("SSH 登录密码（可留空）", "SSH password (optional)")),
                );
                ui.weak(l.t(
                    "仅本次运行使用，不写入会话文件；留空则连接时弹窗询问密码或动态口令。",
                    "Memory only and never saved. Leave blank to be prompted for a password or OTP.",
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
                    "例如 C:\\Users\\you\\.ssh\\id_ed25519；会话仅保存路径，不保存私钥内容。",
                    "For example C:\\Users\\you\\.ssh\\id_ed25519. Sessions store the path, never key contents.",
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
        if before.0 != self.conn || before.1 != self.table {
            self.sessions.changed();
            self.clear_rules();
            self.search.clear();
            self.failed = false;
            self.status = "连接或表已切换，请读取规则。".into();
        }
        let reload = if self.snapshot.is_empty() {
            l.t("读取规则", "Load rules")
        } else {
            l.t("刷新规则", "Refresh rules")
        };
        if primary_wide(ui, reload) {
            self.prepare_read();
        }
        ui.separator();
        ui.strong(l.t("持久化 · 全部 IPv4 表", "Persistence · all IPv4 tables"));
        if let Some(system) = self.detected {
            ui.colored_label(
                accent(ui),
                format!("{} · {}", l.t("自动识别", "Detected"), system.label()),
            );
        } else if self.snapshot.is_empty() {
            ui.weak(l.t("读取规则时自动识别系统", "The OS is detected when rules are loaded"));
        } else {
            ui.label(l.t("未知系统，请选择保存格式", "Unknown OS. Choose a save format:"));
            for system in [System::Debian, System::CentOS] {
                ui.radio_value(&mut self.system, Some(system), system.label());
            }
        }
        if let Some(system) = self.system {
            ui.monospace(system.path());
        }
        let can_save = self.system.is_some() && !self.snapshot.is_empty();
        if ui
            .add_enabled(
                can_save,
                egui::Button::new(l.t("持久化保存到服务器", "Save persistently on server"))
                    .min_size(egui::vec2(ui.available_width(), 34.)),
            )
            .on_hover_text(l.t(
                "通过 iptables-save 写入系统规则文件，执行前需要确认。",
                "Writes all IPv4 tables with iptables-save after confirmation.",
            ))
            .clicked()
        {
            self.prepare_save();
        }
        ui.separator();
        ui.weak(l.t(
            "OpenSSH · sudo -n · 每次执行均需确认",
            "OpenSSH · sudo -n · every run needs confirmation",
        ));
    }

    fn apply_profile(&mut self, profile: Profile) {
        self.conn = profile.conn;
        self.table = TABLES
            .into_iter()
            .find(|t| *t == profile.table)
            .unwrap_or("nat");
        self.password = Default::default();
        self.search.clear();
        self.clear_rules();
        self.terminal = None;
        self.workspace = 0;
        self.failed = false;
        self.view_seen = u8::MAX;
        self.status = "会话已载入，请读取规则。".into();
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
                    shell::State::Running => (
                        accent(ui),
                        l.t("会话进行中 · 点击终端后直接输入，滚轮回看历史", "Session live · click the terminal and type; wheel scrolls history").to_owned(),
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
            shell.show(ui, time, l.motion);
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
                            Auth::Password => l.t("密码交互输入", "password prompt"),
                            Auth::Key => l.t("私钥文件", "private key"),
                        }
                    )
                };
                ui.label(summary);
                ui.add_space(2.);
                ui.weak(l.t(
                    "内嵌终端适合登录、排查和手工运维。密码、私钥口令与 OTP 直接在终端中输入。",
                    "Use the embedded terminal for login, troubleshooting and manual work. Passwords, key passphrases and OTPs are typed directly into it.",
                ));
                ui.add_space(10.);
                if primary(ui, l.t("连接终端", "Connect terminal")) {
                    start = true;
                }
                ui.add_space(8.);
                ui.weak(l.t(
                    "交互终端中的命令直接发送到远端，不受规则批量确认保护；批量编辑仍走规则工作台的确认流程。",
                    "Commands typed in the terminal go straight to the remote host; batch rule edits always use the confirmation flow in the rule workbench.",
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

    fn list_ui(&mut self, ui: &mut Ui, time: f32) {
        let l = self.prefs;
        let mut focus_search = false;
        if self.workspace == 0 && self.draft.is_none() && self.pending.is_none() && self.running.is_none() {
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
                self.prepare_batch();
            }
        }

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
            if !self.batch.is_empty() {
                pill(ui, format!("{} {}", self.batch.len(), l.t("待应用", "staged")), warn(ui));
            }
            if self.stale {
                pill(ui, l.t("需刷新", "stale").to_owned(), danger(ui));
            }
        });

        ui.add_space(6.);
        ui.horizontal_wrapped(|ui| {
            let can_edit = !self.chains.is_empty() && !self.stale && self.draft.is_none();
            ui.add_enabled_ui(can_edit, |ui| {
                if self.table == "nat" {
                    for t in ["SNAT", "DNAT"] {
                        if primary(ui, &format!("+ {t}")) {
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
            if !self.rows.is_empty() {
                ui.separator();
                let search = ui.add(
                    egui::TextEdit::singleline(&mut self.search)
                        .id(egui::Id::new("rule-search"))
                        .desired_width(225.)
                        .hint_text(l.t("按 / 搜索 IP、端口、链、备注", "Press / to search IP, port, chain, comment")),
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
                    "填写左侧连接信息，点击「读取规则」并确认命令。读取后即可批量暂存新增、修改和删除。",
                    "Fill in the connection on the left, then Load rules and confirm the command. Afterwards you can stage adds, edits and deletions as one batch.",
                ));
                ui.weak(l.t(
                    "首次连接请先在终端确认主机指纹，并为远端账号配置免密 sudo。",
                    "Verify the host key once in a terminal and allow passwordless sudo for the remote account.",
                ));
            });
            return;
        }

        let query = self.search.trim().to_lowercase();
        let tray_reserve = if self.batch.is_empty() { 0.0 } else { 190.0 };
        let scroll_height = (ui.available_height() - tray_reserve - 8.0).max(150.0);
        let mut delete_now: Option<Rule> = None;
        let mut edit_now: Option<Rule> = None;
        let mut visible = 0usize;
        let mut clear_filters = false;

        egui::ScrollArea::both()
            .id_salt("rules-scroll")
            .max_height(scroll_height)
            .auto_shrink([false, false])
            .show(ui, |ui| {
                egui::Grid::new("rules")
                    .striped(true)
                    .spacing([14., 9.])
                    .min_col_width(30.)
                    .show(ui, |ui| {
                        for h in [
                            l.t("操作", "Actions"),
                            l.t("链 / 序号", "Chain / #"),
                            l.t("动作", "Target"),
                            l.t("协议", "Proto"),
                            l.t("源 / 端口", "Source / port"),
                            l.t("目的 / 端口", "Destination / port"),
                            l.t("转换至", "Translate to"),
                            l.t("备注 / 参数", "Comment / arguments"),
                        ] {
                            ui.strong(h);
                        }
                        ui.end_row();

                        for r in &self.rows {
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
                                            .on_hover_text(l.t("把这条新增规则取回编辑器", "Take this new rule back into the editor"))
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
            self.prepare_batch();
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

    // ------------------------------------------------------------------ confirmation

    fn confirm_ui(&mut self, ui: &mut Ui, ctx: &egui::Context) {
        let l = self.prefs;
        let mut run = false;
        let mut back = false;
        let mut show_full_value = self.show_full;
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
                badge(ui, "sudo -n", warn(ui));
            });
            ui.add_space(4.);

            match task {
                Task::Read => {
                    ui.label(l.t(
                        "识别远端系统并读取当前规则表，不修改服务器。",
                        "Detect the remote OS and read the current table. Nothing is changed.",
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
                        "将当前运行中的全部 IPv4 表通过 iptables-save 写入系统持久化文件，重启后仍生效。不会清空规则。",
                        "Writes all live IPv4 tables to the system persistence file via iptables-save, so they survive reboot. Nothing is flushed.",
                    ));
                    if let Some(system) = self.system {
                        ui.add_space(2.);
                        ui.horizontal_wrapped(|ui| {
                            ui.strong(system.label());
                            ui.colored_label(blue(ui), "→");
                            ui.monospace(system.path());
                        });
                    }
                }
                Task::Write => {
                    ui.label(if l.english {
                        format!("{} staged change(s) will run as one guarded sudo script. If the live table differs from the snapshot, the whole batch aborts before touching any rule.", batch_len)
                    } else {
                        format!("{batch_len} 项变更将作为一个受快照保护的 sudo 脚本执行；若远端当前表与读取快照不一致，整批在修改任何规则前中止。")
                    });
                    ui.add_space(4.);
        let diff_height = (self
            .batch
            .changes()
            .iter()
            .map(|c| if matches!(c, Change::Replace { .. }) { 54.0 } else { 38.0 })
            .sum::<f32>()
            + 10.0)
            .clamp(170.0, 224.0);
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
            ui.horizontal_wrapped(|ui| {
                ui.colored_label(
                    if l.dark { rgb(0x8fa8c8) } else { rgb(0x5b6b82) },
                    l.t(
                        "只列出将在服务器上以 sudo 执行的 iptables 命令：",
                        "Only the iptables commands run on the server under sudo:",
                    ),
                );
                ui.checkbox(&mut show_full_value, l.t("显示完整脚本", "Show full script"))
                    .on_hover_text(l.t(
                        "包含系统识别、快照校验和文件写入等辅助步骤",
                        "Includes OS detection, snapshot checks and file writes",
                    ));
            });
            let shown = if show_full_value {
                req.full_preview().to_owned()
            } else {
                req.preview()
            };
            let preview_height = (ui.available_height() - 128.0).clamp(80.0, 260.0);
            egui::Frame::new()
                .fill(rgb(0x081120))
                .stroke(Stroke::new(1.0_f32, with_alpha(rgb(0x8be9ff), 0.22)))
                .corner_radius(10)
                .inner_margin(14)
                .show(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    ui.horizontal(|ui| {
                        ui.colored_label(rgb(0x79ead5), format!("{}:{}", self.conn.host, self.conn.port));
                        ui.colored_label(rgb(0xffd479), "sudo -n");
                        if task == Task::Write {
                            ui.colored_label(rgb(0xc2a8ff), format!("batch · {batch_len}"));
                        }
                        if ui
                            .small_button(l.t("复制服务器命令", "Copy server command"))
                            .on_hover_text(l.t(
                                "复制在服务器上执行的完整 sudo 命令",
                                "Copy the exact sudo command sent to the server",
                            ))
                            .clicked()
                        {
                            ui.ctx().copy_text(req.command().to_owned());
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
                    Task::Read => l.t("确认执行读取", "Confirm and read"),
                    Task::Write => l.t("确认执行全部变更", "Confirm and run batch"),
                    Task::Save => l.t("确认持久化保存", "Confirm and save"),
                };
                run = primary(ui, label);
                back = ui.button(l.t("返回", "Back")).on_hover_text(if task == Task::Write {
                    l.t("返回列表，保留待应用队列", "Return to the list and keep the staged queue")
                } else {
                    l.t("取消本次执行", "Cancel this operation")
                }).clicked();
            });
        }
        self.show_full = show_full_value;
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
}

impl eframe::App for Desk {
    fn update(&mut self, ctx: &egui::Context, _: &mut eframe::Frame) {
        // Poll the background SSH worker.
        let finished = if let Some((task, rx)) = &self.running {
            match rx.try_recv() {
                Ok(out) => Some((*task, out)),
                Err(mpsc::TryRecvError::Empty) => None,
                Err(mpsc::TryRecvError::Disconnected) => {
                    Some((*task, Err("SSH 工作线程中断，请重新读取".to_string())))
                }
            }
        } else {
            None
        };
        if let Some((task, out)) = finished {
            self.running = None;
            self.finish(task, out);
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
                    .header(ui, &mut self.workspace, self.running.is_some(), time);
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
                    self.pending.is_none() && self.running.is_none() && self.draft.is_none(),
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
                    if self.running.is_some() {
                        appearance::activity(
                            ui,
                            time,
                            l.t(
                                "正在通过 SSH 执行已确认的命令… 如有密码 / OTP 弹窗请完成验证",
                                "Running the confirmed command over SSH… Complete any password / OTP prompt",
                            ),
                        );
                        return;
                    }
                    if self.pending.is_some() {
                        self.confirm_ui(ui, ctx);
                        return;
                    }
                    if self.draft.is_some() {
                        self.editor_ui(ui);
                        return;
                    }
                    self.list_ui(ui, time);
                });
                if progress < 1.0 {
                    ctx.request_repaint_after(std::time::Duration::from_millis(16));
                }
            });

        if self.prefs.motion && ctx.input(|i| i.focused) {
            // Keep the ambient hero animations running at a calm ~30 fps.
            ctx.request_repaint_after(std::time::Duration::from_millis(33));
        }
    }
}

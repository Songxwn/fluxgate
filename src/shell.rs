//! Embedded interactive SSH shell backed by a local pseudo terminal (ConPTY on Windows).
//! Output is parsed with a small VT100 state machine and painted directly into egui.
use eframe::egui::{
    self, pos2, vec2, Align2, Color32, Event, FontId, Key, Modifiers, Rect, Sense, Stroke,
    StrokeKind, Ui,
};
use portable_pty::{native_pty_system, Child, CommandBuilder, MasterPty, PtySize};
use std::{
    io::{Read, Write},
    sync::mpsc::{self, Receiver, TryRecvError},
    time::{Duration, Instant},
};

const SCROLLBACK: usize = 4000;
const PAD: f32 = 12.0;
const TERM_BG: Color32 = Color32::from_rgb(0x06, 0x0d, 0x1b);
const TERM_FG: Color32 = Color32::from_rgb(0xdc, 0xe9, 0xff);
const TERM_DIM: Color32 = Color32::from_rgb(0x7f, 0x95, 0xb8);
/// Interactive terminals are in canonical mode; a single input line must stay below MAX_CANON.
const MAX_HEREDOC_LINE: usize = 3500;
const BEGIN_TIMEOUT: Duration = Duration::from_secs(15);
const RUN_TIMEOUT: Duration = Duration::from_secs(180);

/// Result of a script executed inside the interactive shell session.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExecOutcome {
    pub output: String,
    pub exit_code: i32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CapPhase {
    WaitingBegin,
    Running,
}

struct Capture {
    begin: String,
    end: String,
    /// Saved shell prompt variable names, used to restore PS1/PS2 if the command times out.
    ps1_var: String,
    ps2_var: String,
    payload: Vec<u8>,
    phase: CapPhase,
    raw: Vec<u8>,
    started: Instant,
}

#[derive(Clone, Debug, PartialEq)]
pub enum State {
    Running,
    Exited(u32),
    Disconnected,
    Failed(String),
}

pub struct Shell {
    parser: vt100::Parser,
    master: Option<Box<dyn MasterPty + Send>>,
    writer: Option<Box<dyn Write + Send>>,
    child: Option<Box<dyn Child + Send + Sync>>,
    rx: Option<Receiver<Vec<u8>>>,
    rows: u16,
    cols: u16,
    scroll: usize,
    state: State,
    label: String,
    focus: bool,
    capture: Option<Capture>,
    /// Short delay after the end marker so the remote prompt settles before the next command.
    settle_until: Option<Instant>,
    pending_outcome: Option<Result<ExecOutcome, String>>,
    exec_outcome: Option<Result<ExecOutcome, String>>,
}

impl Drop for Shell {
    fn drop(&mut self) {
        self.disconnect();
    }
}

impl Shell {
    /// Starts the local OpenSSH client in a fresh pseudo terminal.
    pub fn start(args: &[String], label: &str, ctx: &egui::Context) -> Result<Self, String> {
        Self::spawn_program(&ssh_program(), args, label, ctx)
    }

    fn spawn_program(
        program: &str,
        args: &[String],
        label: &str,
        ctx: &egui::Context,
    ) -> Result<Self, String> {
        let rows = 30u16;
        let cols = 100u16;
        let pair = native_pty_system()
            .openpty(PtySize {
                rows,
                cols,
                pixel_width: 0,
                pixel_height: 0,
            })
            .map_err(|e| format!("无法打开伪终端：{e}"))?;
        let mut cmd = CommandBuilder::new(program);
        for arg in args {
            cmd.arg(arg);
        }
        // The embedded terminal always prompts inside the PTY, never through the GUI askpass helper.
        cmd.env("TERM", "xterm-256color");
        cmd.env_remove("SSH_ASKPASS");
        cmd.env_remove("SSH_ASKPASS_REQUIRE");
        cmd.env_remove("FLUXGATE_ASKPASS");
        cmd.env_remove("FLUXGATE_CHANNEL");
        let child = pair
            .slave
            .spawn_command(cmd)
            .map_err(|e| format!("无法启动本地 OpenSSH：{e}"))?;
        drop(pair.slave);
        let mut reader = pair
            .master
            .try_clone_reader()
            .map_err(|e| format!("无法读取终端输出：{e}"))?;
        let writer = pair
            .master
            .take_writer()
            .map_err(|e| format!("无法连接终端标准输入：{e}"))?;
        let (tx, rx) = mpsc::channel::<Vec<u8>>();
        let repaint = ctx.clone();
        std::thread::spawn(move || {
            let mut buf = [0u8; 8192];
            loop {
                match reader.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if tx.send(buf[..n].to_vec()).is_err() {
                            break;
                        }
                        repaint.request_repaint();
                    }
                }
            }
            repaint.request_repaint();
        });
        Ok(Self {
            parser: vt100::Parser::new(rows, cols, SCROLLBACK),
            master: Some(pair.master),
            writer: Some(writer),
            child: Some(child),
            rx: Some(rx),
            rows,
            cols,
            scroll: 0,
            state: State::Running,
            label: label.to_owned(),
            focus: true,
            capture: None,
            settle_until: None,
            pending_outcome: None,
            exec_outcome: None,
        })
    }

    pub fn label(&self) -> &str {
        &self.label
    }

    pub fn state(&self) -> &State {
        &self.state
    }

    pub fn is_running(&self) -> bool {
        self.state == State::Running
    }

    /// True while a confirmed workbench command is running or settling in this shell.
    pub fn is_busy(&self) -> bool {
        self.capture.is_some() || self.settle_until.is_some()
    }

    /// Returns the finished workbench command result exactly once.
    pub fn take_exec_outcome(&mut self) -> Option<Result<ExecOutcome, String>> {
        self.exec_outcome.take()
    }

    /// Runs a script inside this interactive session. The user must already be at the
    /// target host's POSIX shell prompt (after password/OTP and any bastion menu).
    ///
    /// The script is fed through a quoted heredoc so it never needs a long command line
    /// and no rule text is interpreted by the outer interactive shell. Echo is disabled
    /// before the begin marker and restored before the end marker, so everything captured
    /// between the markers is pure command output.
    pub fn execute(&mut self, script: &str) -> Result<(), String> {
        self.execute_with("sudo -n /bin/sh -s", script)
    }

    fn execute_with(&mut self, runner: &str, script: &str) -> Result<(), String> {
        if self.state != State::Running {
            return Err("交互 Shell 未连接或已结束，请重新连接并完成登录后再试。".into());
        }
        if self.capture.is_some() || self.settle_until.is_some() {
            return Err("交互 Shell 中已有命令正在执行，请等待完成。".into());
        }
        for line in script.lines() {
            if line.len() > MAX_HEREDOC_LINE {
                return Err(format!(
                    "命令中存在过长的一行（{} 字节，上限 {MAX_HEREDOC_LINE} 字节），请缩短备注或参数。",
                    line.len()
                ));
            }
        }
        let token = exec_token();
        let begin = format!("__FLUXGATE_BEGIN_{token}__");
        let end = format!("__FLUXGATE_END_{token}__");
        let eof = format!("__FLUXGATE_EOF_{token}__");
        if script.lines().any(|line| line == eof || line == begin || line == end) {
            return Err("规则文本与执行标记冲突，请稍后重试。".into());
        }
        // Hide the prompt while the command runs and turn echo off so the region between
        // the begin and end markers contains only command output. The original PS1/PS2
        // values are restored by the epilogue on the same compound command line.
        let ps1 = format!("__fg_ps1_{token}");
        let ps2 = format!("__fg_ps2_{token}");
        let initial = format!(
            "{ps1}=$PS1; {ps2}=$PS2; PS1=''; PS2=''; stty -echo; printf '\\n\\033[38;5;80m__FLUXGATE_B%s__\\033[0m\\n' \"EGIN_{token}\""
        );
        let mut payload_lines: Vec<String> = Vec::new();
        payload_lines.push(format!(
            "{runner} <<'{eof}'; __fg_rc=$?; stty echo; printf '\\n\\033[38;5;80m__FLUXGATE_E%s__\\033[0m %s\\n' \"ND_{token}\" \"$__fg_rc\"; PS1=${ps1}; PS2=${ps2}; unset __fg_rc {ps1} {ps2}"
        ));
        payload_lines.extend(script.lines().map(str::to_owned));
        payload_lines.push(eof);
        let mut payload = Vec::new();
        for line in payload_lines {
            payload.extend_from_slice(line.as_bytes());
            payload.push(b'\r');
        }
        self.capture = Some(Capture {
            begin,
            end,
            ps1_var: ps1,
            ps2_var: ps2,
            payload,
            phase: CapPhase::WaitingBegin,
            raw: Vec::new(),
            started: Instant::now(),
        });
        self.send(format!("{initial}\r").as_bytes());
        Ok(())
    }

    /// Drains pending PTY output and notices when the local ssh process exits.
    pub fn pump(&mut self) {
        let mut got_output = false;
        if let Some(rx) = &self.rx {
            loop {
                match rx.try_recv() {
                    Ok(chunk) => {
                        if let Some(cap) = self.capture.as_mut() {
                            cap.raw.extend_from_slice(&chunk);
                        }
                        self.parser.process(&chunk);
                        got_output = true;
                    }
                    Err(TryRecvError::Empty) => break,
                    Err(TryRecvError::Disconnected) => {
                        self.rx = None;
                        break;
                    }
                }
            }
        }
        if got_output {
            self.reset_scroll();
        }
        self.advance_capture();
        if self.state == State::Running {
            if let Some(child) = self.child.as_mut() {
                match child.try_wait() {
                    Ok(Some(status)) => {
                        self.state = State::Exited(status.exit_code());
                        self.writer = None;
                    }
                    Ok(None) => {}
                    Err(e) => {
                        self.state = State::Failed(e.to_string());
                        self.writer = None;
                    }
                }
            }
        }
        if self.state != State::Running {
            if self.capture.take().is_some() && self.exec_outcome.is_none() {
                self.pending_outcome = None;
                self.settle_until = None;
                self.exec_outcome = Some(Err("交互 Shell 已结束，命令未完成。".into()));
            } else {
                // A command that already produced its end marker keeps its real result.
                self.finish_settle(true);
            }
        } else {
            self.finish_settle(false);
        }
    }

    fn finish_settle(&mut self, force: bool) {
        if let Some(deadline) = self.settle_until {
            if force || Instant::now() >= deadline {
                self.settle_until = None;
                if let Some(outcome) = self.pending_outcome.take() {
                    self.exec_outcome = Some(outcome);
                }
            }
        }
    }

    pub fn disconnect(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
        }
        self.writer = None;
        self.master = None;
        if self.capture.take().is_some() && self.pending_outcome.is_none() {
            self.settle_until = None;
            self.exec_outcome = Some(Err("交互 Shell 已断开，命令未完成。".into()));
        }
        // If the command already finished, deliver its real result even on disconnect.
        self.finish_settle(true);
        if self.state == State::Running {
            self.state = State::Disconnected;
        }
    }

    fn advance_capture(&mut self) {
        enum Action {
            Wait,
            SendPayload(Vec<u8>),
            Finish(Result<ExecOutcome, String>),
            Abort {
                message: String,
                /// Restore PS1/PS2 from the saved variables when phase 2 had already begun.
                restore_prompt: bool,
            },
        }
        let action = match self.capture.as_ref() {
            None => Action::Wait,
            Some(cap) => {
                let text = sanitize_terminal_stream(&cap.raw);
                match cap.phase {
                    CapPhase::WaitingBegin => {
                        if text.contains(&cap.begin) {
                            Action::SendPayload(cap.payload.clone())
                        } else if cap.started.elapsed() > BEGIN_TIMEOUT {
                            Action::Abort {
                                message: "在交互 Shell 中未检测到命令开始标记。请确认已完成登录（含 OTP / 堡垒机资产选择）并停在目标 Linux 主机的 Shell 提示符后再试。".into(),
                                restore_prompt: false,
                            }
                        } else {
                            Action::Wait
                        }
                    }
                    CapPhase::Running => {
                        if let Some((output, exit_code)) = extract_completed(&text, &cap.begin, &cap.end) {
                            Action::Finish(Ok(ExecOutcome { output, exit_code }))
                        } else if cap.started.elapsed() > RUN_TIMEOUT {
                            Action::Abort {
                                message: "在交互 Shell 中执行命令超时，已中止。".into(),
                                restore_prompt: true,
                            }
                        } else {
                            Action::Wait
                        }
                    }
                }
            }
        };
        match action {
            Action::Wait => {}
            Action::SendPayload(payload) => {
                self.send(&payload);
                if let Some(cap) = self.capture.as_mut() {
                    cap.phase = CapPhase::Running;
                    cap.started = Instant::now();
                }
            }
            Action::Finish(outcome) => {
                self.capture = None;
                // Let the remote prompt settle briefly so the next injection starts cleanly.
                self.pending_outcome = Some(outcome);
                self.settle_until = Some(Instant::now() + Duration::from_millis(160));
            }
            Action::Abort {
                message,
                restore_prompt,
            } => {
                let vars = self
                    .capture
                    .take()
                    .map(|cap| (cap.ps1_var, cap.ps2_var));
                // Interrupt whatever is pending and make sure echo (and the prompt) is restored.
                self.send(b"\x03");
                if let (true, Some((ps1, ps2))) = (restore_prompt, vars) {
                    let restore = format!(
                        "\rstty echo; PS1=${ps1}; PS2=${ps2}; unset __fg_rc {ps1} {ps2}\r"
                    );
                    self.send(restore.as_bytes());
                } else {
                    self.send(b"\rstty echo\r");
                }
                self.exec_outcome = Some(Err(message));
            }
        }
    }

    pub fn screen_text(&self) -> String {
        self.parser.screen().contents()
    }

    fn reset_scroll(&mut self) {
        if self.scroll != 0 {
            self.scroll = 0;
            self.parser.set_scrollback(0);
        }
    }

    fn send(&mut self, bytes: &[u8]) {
        if bytes.is_empty() {
            return;
        }
        self.reset_scroll();
        let result = match self.writer.as_mut() {
            Some(writer) => writer.write_all(bytes).and_then(|_| writer.flush()),
            None => return,
        };
        if let Err(e) = result {
            if self.state == State::Running {
                self.state = State::Failed(e.to_string());
                self.writer = None;
            }
        }
    }

    fn resize(&mut self, rows: u16, cols: u16) {
        let rows = rows.clamp(4, 300);
        let cols = cols.clamp(20, 400);
        if rows == self.rows && cols == self.cols {
            return;
        }
        self.rows = rows;
        self.cols = cols;
        self.parser.set_size(rows, cols);
        self.parser.set_scrollback(0);
        self.scroll = 0;
        if let Some(master) = &self.master {
            let _ = master.resize(PtySize {
                rows,
                cols,
                pixel_width: 0,
                pixel_height: 0,
            });
        }
    }

    fn scroll_by(&mut self, rows: i32) {
        let next = (self.scroll as i32 + rows).clamp(0, SCROLLBACK as i32) as usize;
        self.parser.set_scrollback(next);
        // The parser clamps to the real scrollback length; keep our offset in sync.
        self.scroll = self.parser.screen().scrollback();
    }

    fn handle_input(&mut self, ui: &Ui) {
        let events = ui.input(|i| i.events.clone());
        let app_cursor = self.parser.screen().application_cursor();
        let bracketed = self.parser.screen().bracketed_paste();
        let mut out: Vec<u8> = Vec::new();
        for event in events {
            match event {
                Event::Text(text) => {
                    for ch in text.chars() {
                        // Control characters arrive through dedicated key mappings below.
                        if !ch.is_control() {
                            let mut buf = [0u8; 4];
                            out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
                        }
                    }
                }
                Event::Paste(text) => {
                    if bracketed {
                        out.extend_from_slice(b"\x1b[200~");
                        out.extend_from_slice(text.as_bytes());
                        out.extend_from_slice(b"\x1b[201~");
                    } else {
                        // A terminal expects CR for Enter; normalise multi-line pastes.
                        let normalized = text.replace("\r\n", "\r").replace('\n', "\r");
                        out.extend_from_slice(normalized.as_bytes());
                    }
                }
                // egui-winit turns Ctrl+C into Copy, Ctrl+X into Cut and Ctrl+V into Paste.
                Event::Copy => out.push(0x03),
                Event::Cut => out.push(0x18),
                Event::Key {
                    key,
                    pressed: true,
                    modifiers,
                    ..
                } => {
                    if let Some(seq) = key_sequence(key, modifiers, app_cursor) {
                        out.extend_from_slice(seq.as_bytes());
                    } else if modifiers.ctrl && !modifiers.alt {
                        if let Some(byte) = ctrl_byte(key) {
                            out.push(byte);
                        }
                    } else if modifiers.alt && !modifiers.ctrl {
                        // Alt+key sends ESC prefix. Text input may also arrive; only handle
                        // keys that do not produce printable text in this branch.
                        if let Some(seq) = alt_sequence(key, app_cursor) {
                            out.extend_from_slice(seq.as_bytes());
                        }
                    }
                }
                _ => {}
            }
        }
        self.send(&out);
    }

    /// Paints and drives the terminal. Must be called with enough vertical space.
    pub fn show(&mut self, ui: &mut Ui, time: f32, motion: bool) {
        self.pump();
        let accent = crate::appearance::accent(ui);
        let size = vec2(ui.available_width(), ui.available_height().max(200.0));
        let (rect, response) = ui.allocate_exact_size(size, Sense::click());
        if response.clicked() || self.focus {
            response.request_focus();
            self.focus = false;
        }
        let focused = response.has_focus();
        let font = FontId::monospace(14.0);
        let (cell_w, row_h) = ui.fonts(|f| (f.glyph_width(&font, 'M'), f.row_height(&font)));
        let cell_w = cell_w.max(1.0);
        let row_h = row_h.max(1.0);

        // Mouse wheel scrolls through local scrollback.
        if response.hovered() {
            let delta = ui.input(|i| i.smooth_scroll_delta.y);
            if delta.abs() > 0.5 {
                self.scroll_by((delta / row_h).round() as i32);
            }
        }

        let cols = (((rect.width() - PAD * 2.0) / cell_w).floor() as i64).clamp(20, 400) as u16;
        let rows = (((rect.height() - PAD * 2.0) / row_h).floor() as i64).clamp(4, 300) as u16;
        self.resize(rows, cols);

        if focused {
            // Keep Tab, arrows and Escape for the remote shell instead of egui focus navigation.
            ui.memory_mut(|m| {
                m.set_focus_lock_filter(
                    response.id,
                    egui::EventFilter {
                        tab: true,
                        horizontal_arrows: true,
                        vertical_arrows: true,
                        escape: true,
                    },
                )
            });
            // While a confirmed workbench command is being injected, lock manual typing so
            // nothing can interleave with the heredoc or its output markers.
            if !self.is_busy() {
                self.handle_input(ui);
            }
        }

        let painter = ui.painter_at(rect);
        painter.rect_filled(rect, 12, TERM_BG);
        painter.rect_stroke(
            rect,
            12,
            Stroke::new(
                1.0_f32,
                if focused {
                    accent.gamma_multiply(0.75)
                } else {
                    crate::appearance::rgb(0x253956)
                },
            ),
            StrokeKind::Inside,
        );
        // A soft top glow gives the terminal some depth.
        crate::appearance::glow(
            &painter,
            pos2(rect.center().x, rect.top() + 10.0),
            rect.width() * 0.45,
            accent,
            0.05,
        );

        let x0 = rect.left() + PAD;
        let y0 = rect.top() + PAD;
        let screen = self.parser.screen();
        for row in 0..rows {
            let y = y0 + row as f32 * row_h;
            let mut run = String::new();
            let mut run_col = 0u16;
            let mut run_color = TERM_DIM;
            for col in 0..cols {
                let Some(cell) = screen.cell(row, col) else {
                    continue;
                };
                if cell.is_wide_continuation() {
                    continue;
                }
                let mut fg = vt_color(cell.fgcolor(), TERM_FG);
                let mut bg = vt_color(cell.bgcolor(), TERM_BG);
                if cell.inverse() {
                    std::mem::swap(&mut fg, &mut bg);
                }
                if cell.bold() && fg == TERM_FG {
                    fg = Color32::from_rgb(0xff, 0xff, 0xff);
                }
                let colored_bg = bg != TERM_BG;
                if !run.is_empty() && (colored_bg || fg != run_color) {
                    paint_run(&painter, &run, run_col, y, x0, cell_w, &font, run_color);
                    run.clear();
                }
                if run.is_empty() {
                    run_col = col;
                    run_color = fg;
                }
                if colored_bg {
                    painter.rect_filled(
                        Rect::from_min_size(
                            pos2(x0 + col as f32 * cell_w, y),
                            vec2(cell_w, row_h),
                        ),
                        0,
                        bg,
                    );
                }
                let contents = cell.contents();
                if contents.is_empty() {
                    run.push(' ');
                } else {
                    run.push_str(&contents);
                }
            }
            if !run.is_empty() {
                paint_run(&painter, &run, run_col, y, x0, cell_w, &font, run_color);
            }
        }

        // Draw a block cursor when the live screen is in view.
        if self.scroll == 0 && !screen.hide_cursor() && self.state == State::Running {
            let (crow, ccol) = screen.cursor_position();
            if crow < rows {
                let ccol = ccol.min(cols.saturating_sub(1));
                let crect = Rect::from_min_size(
                    pos2(x0 + ccol as f32 * cell_w, y0 + crow as f32 * row_h),
                    vec2(cell_w, row_h),
                );
                let blink = if motion && focused {
                    (time * 2.2).fract() < 0.62
                } else {
                    true
                };
                if blink {
                    let alpha = if focused { 0.55 } else { 0.25 };
                    painter.rect_filled(crect, 1, crate::appearance::with_alpha(accent, alpha));
                    painter.rect_stroke(
                        crect,
                        1,
                        Stroke::new(1.0_f32, accent.gamma_multiply(0.8)),
                        StrokeKind::Inside,
                    );
                }
            }
        }

        // Scrollback position badge.
        if self.scroll > 0 {
            let label = format!("↑ 回看 {} 行 · 输入或滚轮回到底部", self.scroll);
            let badge = Rect::from_min_size(
                pos2(rect.right() - 248.0, rect.top() + 10.0),
                vec2(236.0, 24.0),
            );
            painter.rect_filled(badge, 6, crate::appearance::rgb(0x13233e));
            painter.text(
                badge.center(),
                Align2::CENTER_CENTER,
                label,
                FontId::proportional(12.0),
                crate::appearance::rgb(0x9fd8ff),
            );
        }

        if self.state != State::Running && self.scroll == 0 {
            let badge = Rect::from_min_size(
                pos2(rect.right() - 196.0, rect.bottom() - 32.0),
                vec2(184.0, 24.0),
            );
            painter.rect_filled(badge, 6, crate::appearance::rgb(0x2a1a2a));
            let text = match &self.state {
                State::Exited(code) => format!("会话已结束 · exit {code}"),
                State::Disconnected => "会话已断开".to_string(),
                State::Failed(e) => format!("终端错误 · {}", truncate(e, 22)),
                State::Running => String::new(),
            };
            painter.text(
                badge.center(),
                Align2::CENTER_CENTER,
                text,
                FontId::proportional(12.0),
                Color32::from_rgb(0xff, 0x9f, 0xad),
            );
        }

        // Keep the caret alive while focused and the terminal is running.
        if focused && self.is_running() {
            ui.ctx()
                .request_repaint_after(std::time::Duration::from_millis(120));
        }
    }
}

fn exec_token() -> String {
    let mut bytes = [0u8; 8];
    if getrandom::fill(&mut bytes).is_err() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0);
        bytes = nanos.to_le_bytes();
    }
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Converts raw PTY bytes into searchable plain text: ANSI CSI/OSC sequences and control
/// characters are removed, CRLF is normalised to LF. Real iptables output is plain text,
/// so the result is also what we feed to the rule parser.
fn sanitize_terminal_stream(raw: &[u8]) -> String {
    let text = String::from_utf8_lossy(raw);
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            match chars.next() {
                Some('[') => {
                    // CSI: parameter/intermediate bytes followed by a final byte 0x40..=0x7e.
                    for n in chars.by_ref() {
                        if ('\u{40}'..='\u{7e}').contains(&n) {
                            break;
                        }
                    }
                }
                Some(']') => {
                    // OSC: terminated by BEL or ST (ESC \).
                    while let Some(n) = chars.next() {
                        if n == '\x07' {
                            break;
                        }
                        if n == '\x1b' {
                            if chars.peek() == Some(&'\\') {
                                chars.next();
                            }
                            break;
                        }
                    }
                }
                Some('(') | Some(')') | Some('*') | Some('+') => {
                    let _ = chars.next();
                }
                _ => {}
            }
        } else if c == '\n' || c == '\t' {
            out.push(c);
        } else if c == '\r' || c.is_control() {
            // PTY CRLF becomes LF; other control characters are not part of captured output.
        } else {
            out.push(c);
        }
    }
    out
}

/// Finds an end marker such as `__FLUXGATE_END_x__ 0` anywhere in the stream and parses
/// its exit code. ConPTY can join echoed prompt text and marker output on one line, so
/// substring matching is used; the echoed epilogue only contains split marker pieces.
fn find_end_marker(text: &str, end: &str) -> Option<(usize, usize, i32)> {
    let mut from = 0;
    while let Some(offset) = text[from..].find(end) {
        let start = from + offset;
        let after = start + end.len();
        let rest = &text[after..];
        let trimmed = rest.trim_start();
        // The marker is followed by a space and the decimal exit code.
        let code_text: String = trimmed
            .chars()
            .take_while(|c| c.is_ascii_digit() || *c == '-')
            .collect();
        if !code_text.is_empty() {
            if let Ok(code) = code_text.parse::<i32>() {
                return Some((start, after, code));
            }
        }
        from = after;
    }
    None
}

/// Extracts clean output and the exit code between the begin and end markers. The echoed
/// command never contains a complete marker (it is assembled from split pieces), so the
/// first full marker occurrence is always the real output marker.
fn extract_completed(text: &str, begin: &str, end: &str) -> Option<(String, i32)> {
    let begin_start = text.find(begin)?;
    let after_begin = begin_start + begin.len();
    let tail = &text[after_begin..];
    let (end_start, _, exit_code) = find_end_marker(tail, end)?;
    Some((tail[..end_start].trim().to_owned(), exit_code))
}

fn ssh_program() -> String {
    // Prefer the inbox OpenSSH client so the app also works when launched from Explorer.
    #[cfg(windows)]
    {
        if let Some(root) = std::env::var_os("SystemRoot") {
            let candidate = std::path::PathBuf::from(root)
                .join("System32")
                .join("OpenSSH")
                .join("ssh.exe");
            if candidate.is_file() {
                return candidate.to_string_lossy().into_owned();
            }
        }
    }
    "ssh".to_owned()
}

fn paint_run(
    painter: &egui::Painter,
    run: &str,
    col: u16,
    y: f32,
    x0: f32,
    cell_w: f32,
    font: &FontId,
    color: Color32,
) {
    if run.trim().is_empty() && color == TERM_DIM {
        return;
    }
    painter.text(
        pos2(x0 + col as f32 * cell_w, y),
        Align2::LEFT_TOP,
        run,
        font.clone(),
        color,
    );
}

fn truncate(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        return text.to_owned();
    }
    let mut out: String = text.chars().take(max.saturating_sub(1)).collect();
    out.push('…');
    out
}

fn ctrl_byte(key: Key) -> Option<u8> {
    let n = match key {
        Key::A => 1,
        Key::B => 2,
        Key::C => 3,
        Key::D => 4,
        Key::E => 5,
        Key::F => 6,
        Key::G => 7,
        Key::H => 8,
        Key::I => 9,
        Key::J => 10,
        Key::K => 11,
        Key::L => 12,
        Key::M => 13,
        Key::N => 14,
        Key::O => 15,
        Key::P => 16,
        Key::Q => 17,
        Key::R => 18,
        Key::S => 19,
        Key::T => 20,
        Key::U => 21,
        Key::V => 22,
        Key::W => 23,
        Key::X => 24,
        Key::Y => 25,
        Key::Z => 26,
        _ => return None,
    };
    Some(n)
}

fn key_sequence(key: Key, modifiers: Modifiers, app_cursor: bool) -> Option<&'static str> {
    let seq = match key {
        Key::Enter => "\r",
        Key::Backspace => "\x7f",
        Key::Tab if modifiers.shift => "\x1b[Z",
        Key::Tab => "\t",
        Key::Escape => "\x1b",
        Key::ArrowUp => {
            if app_cursor {
                "\x1bOA"
            } else {
                "\x1b[A"
            }
        }
        Key::ArrowDown => {
            if app_cursor {
                "\x1bOB"
            } else {
                "\x1b[B"
            }
        }
        Key::ArrowRight => {
            if app_cursor {
                "\x1bOC"
            } else {
                "\x1b[C"
            }
        }
        Key::ArrowLeft => {
            if app_cursor {
                "\x1bOD"
            } else {
                "\x1b[D"
            }
        }
        Key::Home => {
            if app_cursor {
                "\x1bOH"
            } else {
                "\x1b[H"
            }
        }
        Key::End => {
            if app_cursor {
                "\x1bOF"
            } else {
                "\x1b[F"
            }
        }
        Key::Delete => "\x1b[3~",
        Key::Insert => "\x1b[2~",
        Key::PageUp => "\x1b[5~",
        Key::PageDown => "\x1b[6~",
        Key::F1 => "\x1bOP",
        Key::F2 => "\x1bOQ",
        Key::F3 => "\x1bOR",
        Key::F4 => "\x1bOS",
        Key::F5 => "\x1b[15~",
        Key::F6 => "\x1b[17~",
        Key::F7 => "\x1b[18~",
        Key::F8 => "\x1b[19~",
        Key::F9 => "\x1b[20~",
        Key::F10 => "\x1b[21~",
        Key::F11 => "\x1b[23~",
        Key::F12 => "\x1b[24~",
        _ => return None,
    };
    // Modified navigation keys should not be swallowed by the plain mapping above.
    if !matches!(key, Key::Tab | Key::Enter | Key::Backspace | Key::Escape)
        && modifiers.ctrl
        && !modifiers.alt
    {
        return None;
    }
    Some(seq)
}

fn alt_sequence(key: Key, _app_cursor: bool) -> Option<&'static str> {
    match key {
        Key::Backspace => Some("\x1b\x7f"),
        Key::Enter => Some("\x1b\r"),
        _ => None,
    }
}

fn vt_color(color: vt100::Color, default: Color32) -> Color32 {
    match color {
        vt100::Color::Default => default,
        vt100::Color::Idx(index) => index_color(index),
        vt100::Color::Rgb(r, g, b) => Color32::from_rgb(r, g, b),
    }
}

fn index_color(index: u8) -> Color32 {
    const PALETTE: [u32; 16] = [
        0x0b1220, 0xff6b81, 0x56e39f, 0xffd166, 0x6ea8ff, 0xc792ea, 0x5eead4, 0xdbe7f5, 0x586884,
        0xff8fa3, 0x7cf0b4, 0xffe08a, 0x8bbcff, 0xd9b3ff, 0x84f2e0, 0xffffff,
    ];
    match index {
        0..=15 => crate::appearance::rgb(PALETTE[index as usize]),
        16..=231 => {
            let i = index - 16;
            let r = i / 36;
            let g = (i % 36) / 6;
            let b = i % 6;
            let level = |c: u8| if c == 0 { 0 } else { 55 + c * 40 };
            Color32::from_rgb(level(r), level(g), level(b))
        }
        232..=255 => {
            let v = 8 + (index - 232) * 10;
            Color32::from_rgb(v, v, v)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ctrl_and_special_keys_map_to_terminal_bytes() {
        assert_eq!(ctrl_byte(Key::C), Some(0x03));
        assert_eq!(ctrl_byte(Key::D), Some(0x04));
        assert_eq!(ctrl_byte(Key::L), Some(0x0c));
        assert_eq!(ctrl_byte(Key::Z), Some(0x1a));
        assert_eq!(ctrl_byte(Key::ArrowUp), None);
        let plain = Modifiers::NONE;
        assert_eq!(key_sequence(Key::Enter, plain, false), Some("\r"));
        assert_eq!(key_sequence(Key::Backspace, plain, false), Some("\x7f"));
        assert_eq!(key_sequence(Key::ArrowUp, plain, false), Some("\x1b[A"));
        assert_eq!(key_sequence(Key::ArrowUp, plain, true), Some("\x1bOA"));
        assert_eq!(key_sequence(Key::Tab, plain, false), Some("\t"));
        assert_eq!(
            key_sequence(Key::Tab, Modifiers::SHIFT, false),
            Some("\x1b[Z")
        );
        assert_eq!(key_sequence(Key::PageUp, plain, false), Some("\x1b[5~"));
        let ctrl = Modifiers::CTRL;
        assert_eq!(key_sequence(Key::ArrowUp, ctrl, false), None);
    }

    #[test]
    fn ansi_palette_and_24bit_colours_are_supported() {
        assert_eq!(index_color(0), Color32::from_rgb(0x0b, 0x12, 0x20));
        assert_eq!(index_color(15), Color32::from_rgb(0xff, 0xff, 0xff));
        assert_eq!(index_color(16), Color32::from_rgb(0, 0, 0));
        assert_eq!(index_color(196), Color32::from_rgb(255, 0, 0));
        assert_eq!(index_color(232), Color32::from_rgb(8, 8, 8));
        assert_eq!(index_color(255), Color32::from_rgb(238, 238, 238));
        assert_eq!(
            vt_color(vt100::Color::Rgb(1, 2, 3), TERM_FG),
            Color32::from_rgb(1, 2, 3)
        );
        assert_eq!(vt_color(vt100::Color::Default, TERM_FG), TERM_FG);
    }

    #[test]
    fn vt100_parser_handles_typical_shell_output() {
        let mut parser = vt100::Parser::new(24, 80, 100);
        parser.process(b"\x1b[32mroot@edge:~#\x1b[0m iptables -t nat -S\r\n");
        let contents = parser.screen().contents();
        assert!(contents.contains("root@edge:~# iptables -t nat -S"));
        parser.set_scrollback(1);
        assert_eq!(parser.screen().scrollback(), 0, "no scrollback exists yet");
        parser.process(b"\x1b]0;edge-nat-01\x07");
        assert_eq!(parser.screen().title(), "edge-nat-01");
    }

    #[test]
    fn markers_are_extracted_from_noisy_terminal_output() {
        let begin = "__FLUXGATE_BEGIN_ab12cd34__";
        let end = "__FLUXGATE_END_ab12cd34__";
        let raw = format!(
            "stty -echo; printf '\\n\\033[38;5;80m__FLUXGATE_B%s__\\033[0m\\n' \"EGIN_ab12cd34\"\r\n\
             \x1b[38;5;80m{begin}\x1b[0m\r\n\
             FLUXGATE:debian\r\n-P PREROUTING ACCEPT\r\n-A PREROUTING -p tcp --dport 443 -j DNAT --to-destination 10.0.0.2:8443\r\n\
             \x1b[38;5;80m{end}\x1b[0m 0\r\nroot@edge-nat-01:~# "
        );
        let text = sanitize_terminal_stream(raw.as_bytes());
        let (output, code) = extract_completed(&text, begin, end).unwrap();
        assert_eq!(code, 0);
        assert_eq!(
            output,
            "FLUXGATE:debian\n-P PREROUTING ACCEPT\n-A PREROUTING -p tcp --dport 443 -j DNAT --to-destination 10.0.0.2:8443"
        );
        assert!(!output.contains("__FLUXGATE_"));

        // ConPTY may glue the echoed command and the marker output onto one line.
        let echoed =
            "printf '\\n\\033[38;5;80m__FLUXGATE_B%s__\\033[0m\\n' \"EGIN_ab12cd34\"";
        assert!(!echoed.contains(begin));
        let glued = format!("{echoed}{begin}\r\nFLUXGATE:debian\r\n{end} 0\r\n");
        let (output, code) =
            extract_completed(&sanitize_terminal_stream(glued.as_bytes()), begin, end).unwrap();
        assert_eq!((output.as_str(), code), ("FLUXGATE:debian", 0));

        // A failed command keeps its error output and exit code.
        let failed = format!(
            "{begin}\r\nsudo: a password is required\r\n{end} 1\r\n"
        );
        let text = sanitize_terminal_stream(failed.as_bytes());
        let (output, code) = extract_completed(&text, begin, end).unwrap();
        assert_eq!(code, 1);
        assert_eq!(output, "sudo: a password is required");

        // The end marker also works when glued to the last output line without a newline.
        let glued_end = format!("{begin}\r\ntrailing output{end} 200\r\n");
        let (output, code) =
            extract_completed(&sanitize_terminal_stream(glued_end.as_bytes()), begin, end)
                .unwrap();
        assert_eq!((output.as_str(), code), ("trailing output", 200));

        // Until the real end marker arrives nothing is reported.
        let partial = format!("{begin}\r\nstill running\r\n");
        assert!(extract_completed(&sanitize_terminal_stream(partial.as_bytes()), begin, end).is_none());
    }

    fn find_bash() -> Option<String> {
        let mut candidates: Vec<&str> = Vec::new();
        #[cfg(windows)]
        {
            candidates.extend([
                r"C:\Program Files\Git\bin\bash.exe",
                r"C:\Program Files\Git\usr\bin\bash.exe",
            ]);
        }
        candidates.push("bash");
        for candidate in candidates {
            let ok = std::process::Command::new(candidate)
                .arg("--version")
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status()
                .map(|s| s.success())
                .unwrap_or(false);
            if ok {
                return Some(candidate.to_owned());
            }
        }
        None
    }

    #[test]
    fn executes_script_inside_the_pty_and_captures_output() {
        // Uses a local interactive bash (available on the Windows runner via Git Bash) in
        // place of the remote host. Skipped only where no bash is installed at all.
        let Some(bash) = find_bash() else {
            return;
        };
        let ctx = egui::Context::default();
        let args = vec![
            "--norc".to_string(),
            "--noprofile".to_string(),
            "-i".to_string(),
        ];
        let Ok(mut shell) = Shell::spawn_program(&bash, &args, "pty-test", &ctx) else {
            return;
        };
        let prompt_deadline = Instant::now() + Duration::from_secs(10);
        while Instant::now() < prompt_deadline {
            shell.pump();
            let text = shell.screen_text();
            if text.contains('$') || text.contains('#') {
                break;
            }
            std::thread::sleep(Duration::from_millis(40));
        }
        let long_line = "L".repeat(500);
        let script = format!(
            "printf 'FLUXGATE:test\\n-P PREROUTING ACCEPT\\n'\necho second line\necho {long_line}"
        );
        shell.execute_with("/bin/sh -s", &script).unwrap();
        assert!(shell.is_busy());
        assert!(shell.execute_with("/bin/sh -s", "echo second").is_err());
        let deadline = Instant::now() + Duration::from_secs(25);
        let mut outcome = None;
        while Instant::now() < deadline {
            shell.pump();
            if let Some(result) = shell.take_exec_outcome() {
                outcome = Some(result);
                break;
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        let result = outcome.expect("script execution in the interactive shell must finish");
        let out = result.expect("script execution must succeed");
        assert_eq!(out.exit_code, 0, "captured output: {:?}", out.output);
        assert!(out.output.contains("FLUXGATE:test"), "captured: {:?}", out.output);
        assert!(out.output.contains("-P PREROUTING ACCEPT"), "captured: {:?}", out.output);
        assert!(out.output.contains("second line"), "captured: {:?}", out.output);
        // Long rule lines must survive ConPTY wrapping intact for parsing.
        assert!(
            out.output.contains(&long_line),
            "a 500-character output line was wrapped or lost: {:?}",
            out.output
        );
        assert!(!out.output.contains("__FLUXGATE_"), "markers leaked: {:?}", out.output);
        assert!(!shell.is_busy());
        // The shell stays usable for further confirmed commands, one after another.
        for round in 2..=5 {
            let marker = format!("again{round}");
            shell
                .execute_with("/bin/sh -s", &format!("echo {marker}"))
                .unwrap();
            let deadline = Instant::now() + Duration::from_secs(25);
            let mut result = None;
            let mut debug_tail = String::new();
            while Instant::now() < deadline {
                shell.pump();
                if let Some(cap) = shell.capture.as_ref() {
                    debug_tail = sanitize_terminal_stream(&cap.raw);
                    if debug_tail.len() > 4000 {
                        debug_tail = debug_tail[debug_tail.len() - 4000..].to_owned();
                    }
                }
                if let Some(outcome) = shell.take_exec_outcome() {
                    result = Some(outcome);
                    break;
                }
                std::thread::sleep(Duration::from_millis(25));
            }
            let outcome = match result {
                Some(Ok(outcome)) => outcome,
                Some(Err(error)) => panic!(
                    "command round {round} failed: {error}\n--- capture tail ---\n{debug_tail}\n--- screen ---\n{}",
                    shell.screen_text()
                ),
                None => panic!(
                    "command round {round} timed out\n--- capture tail ---\n{debug_tail}\n--- screen ---\n{}",
                    shell.screen_text()
                ),
            };
            assert_eq!(outcome.exit_code, 0, "round {round} output: {:?}", outcome.output);
            assert!(
                outcome.output.contains(&marker),
                "round {round} captured: {:?}",
                outcome.output
            );
        }
    }
}

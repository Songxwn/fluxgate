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
const MAX_COMMAND_LINE: usize = 3500;
/// A command may wait for the user to type a sudo password, so allow a few minutes.
const RUN_TIMEOUT: Duration = Duration::from_secs(300);

/// Result of direct sudo commands executed inside the interactive shell session.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExecOutcome {
    /// Captured output for each typed command, in the order the commands were sent.
    pub outputs: Vec<String>,
}

impl ExecOutcome {
    /// All outputs joined by a newline (used by single-command operations).
    pub fn output(&self) -> String {
        self.outputs.join("\n")
    }
}

struct Capture {
    /// The shell prompt captured right before the first command was sent. Completion of each
    /// direct command is detected by the prompt appearing again.
    prompt: String,
    commands: Vec<String>,
    next: usize,
    raw: Vec<u8>,
    started: Instant,
    outputs: Vec<String>,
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

    /// Captures the prompt currently displayed at the cursor (the text on the cursor row).
    fn current_prompt(&self) -> Option<String> {
        let screen = self.parser.screen();
        let (row, col) = screen.cursor_position();
        if col == 0 {
            return None;
        }
        let mut text = String::new();
        for c in 0..col {
            if let Some(cell) = screen.cell(row, c) {
                if cell.is_wide_continuation() {
                    continue;
                }
                text.push_str(&cell.contents());
            }
        }
        let prompt = text.trim_end().to_owned();
        (!prompt.is_empty()).then_some(prompt)
    }

    /// Types each command directly into the interactive shell, one line at a time, and waits
    /// for the shell prompt to return before sending the next one. This keeps sudo interactive:
    /// if sudo asks for a password, the user types it right in this terminal.
    pub fn execute_commands(&mut self, commands: &[String]) -> Result<(), String> {
        if self.state != State::Running {
            return Err("交互 Shell 未连接或已结束，请重新连接并完成登录后再试。".into());
        }
        if self.capture.is_some() || self.settle_until.is_some() {
            return Err("交互 Shell 中已有命令正在执行，请等待完成。".into());
        }
        if commands.is_empty() {
            return Err("没有可执行的命令。".into());
        }
        for command in commands {
            if command.len() > MAX_COMMAND_LINE {
                return Err(format!(
                    "单条命令过长（{} 字节，上限 {MAX_COMMAND_LINE} 字节），请缩短备注或参数。",
                    command.len()
                ));
            }
            if command.is_empty() || command.chars().any(|c| c.is_control()) {
                return Err("命令中包含换行或控制字符，无法在交互 Shell 中直接输入。".into());
            }
        }
        let prompt = self.current_prompt().ok_or_else(|| {
            "无法识别当前 Shell 提示符。请确认已完成登录（含 OTP / 堡垒机资产选择）并停在目标 Linux 主机的 Shell 提示符后再试。"
                .to_string()
        })?;
        self.capture = Some(Capture {
            prompt,
            commands: commands.to_vec(),
            next: 0,
            raw: Vec::new(),
            started: Instant::now(),
            outputs: Vec::new(),
        });
        self.send_current_command();
        Ok(())
    }

    fn send_current_command(&mut self) {
        let Some(command) = self
            .capture
            .as_ref()
            .map(|cap| cap.commands[cap.next].clone())
        else {
            return;
        };
        if let Some(cap) = self.capture.as_mut() {
            cap.raw.clear();
            cap.started = Instant::now();
        }
        // Exactly the direct command followed by Enter, as if typed by the user.
        self.send(format!("{command}\r").as_bytes());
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
            Next(Vec<String>),
            Finish(Result<ExecOutcome, String>),
            Abort { message: String, interrupt: bool },
        }
        let action = match self.capture.as_ref() {
            None => Action::Wait,
            Some(cap) => {
                let command = &cap.commands[cap.next];
                let is_last = cap.next + 1 >= cap.commands.len();
                let text = sanitize_terminal_stream(&cap.raw);
                let mut action = Action::Wait;
                if let Some(echo_end) = find_echo_end(&text, command) {
                    let after_echo = &text[echo_end..];
                    if let Some(prompt_pos) = find_prompt_position(after_echo, &cap.prompt) {
                        let output = after_echo[..prompt_pos]
                            .trim_matches('\n')
                            .trim_end()
                            .to_owned();
                        if output_looks_failed(&output) {
                            action = Action::Abort {
                                message: format!(
                                    "命令执行失败：\n{}",
                                    if output.is_empty() {
                                        command.as_str()
                                    } else {
                                        output.as_str()
                                    }
                                ),
                                interrupt: false,
                            };
                        } else {
                            let mut outputs = cap.outputs.clone();
                            outputs.push(output);
                            if is_last {
                                action = Action::Finish(Ok(ExecOutcome { outputs }));
                            } else {
                                action = Action::Next(outputs);
                            }
                        }
                    }
                }
                if matches!(action, Action::Wait) && cap.started.elapsed() > RUN_TIMEOUT {
                    action = Action::Abort {
                        message: "在交互 Shell 中执行命令超时，已中止。".into(),
                        interrupt: true,
                    };
                }
                action
            }
        };
        match action {
            Action::Wait => {}
            Action::Next(outputs) => {
                if let Some(cap) = self.capture.as_mut() {
                    cap.outputs = outputs;
                    cap.next += 1;
                }
                self.send_current_command();
            }
            Action::Finish(outcome) => {
                self.capture = None;
                // Let the remote prompt settle briefly so the next typed command starts cleanly.
                self.pending_outcome = Some(outcome);
                self.settle_until = Some(Instant::now() + Duration::from_millis(160));
            }
            Action::Abort { message, interrupt } => {
                self.capture = None;
                if interrupt {
                    // Interrupt the stuck command and return to the prompt.
                    self.send(b"\x03");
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
    pub fn show(
        &mut self,
        ui: &mut Ui,
        time: f32,
        motion: bool,
        prefs: crate::appearance::Preferences,
    ) {
        self.pump();
        let accent = crate::appearance::accent(ui);
        let size = vec2(ui.available_width(), ui.available_height().max(200.0));
        let (rect, response) = ui.allocate_exact_size(size, Sense::click());
        // Right-click menu: copy the terminal text or paste from the clipboard.
        let mut copy_requested = false;
        let mut paste_requested = false;
        response.context_menu(|ui| {
            if ui
                .button(prefs.t("复制（屏幕文本）", "Copy (screen text)"))
                .clicked()
            {
                copy_requested = true;
                ui.close_menu();
            }
            if ui.button(prefs.t("粘贴", "Paste")).clicked() {
                paste_requested = true;
                ui.close_menu();
            }
        });
        if copy_requested {
            ui.ctx().copy_text(self.screen_text());
        }
        if paste_requested {
            // Ask egui for an Event::Paste with the current clipboard contents next frame.
            self.focus = true;
            ui.ctx()
                .send_viewport_cmd(egui::ViewportCommand::RequestPaste);
        }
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
            // Input stays enabled while a command runs so the user can answer a sudo
            // password prompt (and paste into it) directly in the terminal.
            self.handle_input(ui);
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

/// Finds where the echoed command ends in the terminal stream. Echoed text may wrap across
/// lines, so line breaks are ignored while matching. Returns the byte offset after the echo.
fn find_echo_end(text: &str, command: &str) -> Option<usize> {
    let wanted: Vec<char> = command
        .chars()
        .filter(|c| *c != '\r' && *c != '\n')
        .collect();
    if wanted.is_empty() {
        return None;
    }
    let chars: Vec<(usize, char)> = text
        .char_indices()
        .filter(|(_, c)| *c != '\r' && *c != '\n')
        .collect();
    for start in 0..chars.len() {
        if chars[start].1 != wanted[0] {
            continue;
        }
        let mut matched = 0;
        while matched < wanted.len()
            && start + matched < chars.len()
            && chars[start + matched].1 == wanted[matched]
        {
            matched += 1;
        }
        if matched == wanted.len() {
            let (byte_index, ch) = chars[start + matched - 1];
            return Some(byte_index + ch.len_utf8());
        }
    }
    None
}

/// Finds the completion prompt after the echoed command. Long prompts (user@host etc.)
/// are specific enough to match anywhere; short prompts such as `#` or `$` must start a
/// line so a character in command output cannot end the capture early.
fn find_prompt_position(text: &str, prompt: &str) -> Option<usize> {
    if prompt.is_empty() {
        return None;
    }
    if prompt.len() >= 6 {
        return text.find(prompt);
    }
    let mut from = 0;
    while let Some(offset) = text[from..].find(prompt) {
        let pos = from + offset;
        if pos == 0 || text[..pos].ends_with('\n') {
            return Some(pos);
        }
        from = pos + prompt.len();
    }
    None
}

/// Recognises common failure output from sudo and iptables without running any helper command.
fn output_looks_failed(output: &str) -> bool {
    output.lines().any(|line| {
        let l = line.trim().to_ascii_lowercase();
        l.starts_with("sudo")
            || l.starts_with("iptables")
            || l.contains("sorry, try again")
            || l.contains("command not found")
            || l.contains("permission denied")
            || l.contains("no chain/target/match")
            || l.contains("bad argument")
            || l.contains("^c")
    })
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

    fn captured_after_echo(raw: &str, command: &str, prompt: &str) -> Option<String> {
        let text = sanitize_terminal_stream(raw.as_bytes());
        let echo_end = find_echo_end(&text, command)?;
        let after = &text[echo_end..];
        let pos = after.find(prompt)?;
        Some(after[..pos].trim_matches('\n').trim_end().to_owned())
    }

    #[test]
    fn direct_command_output_is_captured_after_the_echo_until_the_prompt() {
        let command = "sudo iptables -t nat -S";
        let prompt = "root@edge:~#";
        let raw = format!(
            "{command}\r\n-P PREROUTING ACCEPT\r\n-A PREROUTING -p tcp --dport 443 -j DNAT --to-destination 10.0.0.2:8443\r\n{prompt} "
        );
        assert_eq!(
            captured_after_echo(&raw, command, prompt).unwrap(),
            "-P PREROUTING ACCEPT\n-A PREROUTING -p tcp --dport 443 -j DNAT --to-destination 10.0.0.2:8443"
        );

        // Echo wrapped by the terminal width: line breaks inside the echo are ignored.
        let wrapped = format!(
            "sudo iptables -t nat -\r\nS\r\n-P PREROUTING ACCEPT\r\n{prompt} "
        );
        assert_eq!(
            captured_after_echo(&wrapped, command, prompt).unwrap(),
            "-P PREROUTING ACCEPT"
        );

        // Echo and the first output line glued together without a newline (ConPTY).
        let glued = format!("{command}-P PREROUTING ACCEPT\r\n{prompt} ");
        assert_eq!(
            captured_after_echo(&glued, command, prompt).unwrap(),
            "-P PREROUTING ACCEPT"
        );

        // While the command is still running (or waiting for a sudo password) no prompt → None.
        let waiting = format!(
            "{command}\r\n[sudo] password for alice: "
        );
        assert!(captured_after_echo(&waiting, command, prompt).is_none());

        // A prompt-looking string inside command output is not the end while the real prompt is
        // still missing; the real prompt after the output completes the capture.
        let partial = format!("{command}\r\nnot done yet\r\n");
        assert!(captured_after_echo(&partial, command, prompt).is_none());
        assert!(find_echo_end("still typing", command).is_none());

        // Short root/user prompts only match at the start of a line.
        let root_raw = "sudo iptables -t nat -S\r\n-A PREROUTING -m comment --comment '# keep' -j RETURN\r\n# ";
        let text = sanitize_terminal_stream(root_raw.as_bytes());
        let end = find_echo_end(&text, command).unwrap();
        let pos = find_prompt_position(&text[end..], "#").unwrap();
        assert!(text[end..][..pos].contains("--comment '# keep'"));
        assert!(find_prompt_position("echo '# in output'\n", "#").is_none());
    }

    #[test]
    fn failure_output_from_sudo_or_iptables_is_recognised() {
        for failed in [
            "sudo: a password is required",
            "sudo: 3 incorrect password attempts",
            "iptables: No chain/target/match by that name.",
            "iptables v1.8.7 (nf_tables): Bad argument",
            "iptables-save: Permission denied",
            "bash: iptables: command not found",
            "Sorry, try again.",
            "^C",
        ] {
            assert!(output_looks_failed(failed), "{failed}");
        }
        for ok in [
            "",
            "-P PREROUTING ACCEPT",
            "-A PREROUTING -s 1.2.3.4/32 -j DNAT --to-destination 10.0.0.2:80",
            "We trust you have received the usual lecture from the local System",
            "[sudo] password for alice:",
        ] {
            assert!(!output_looks_failed(ok), "{ok}");
        }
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

    fn wait_for_outcome(shell: &mut Shell, timeout: Duration) -> Option<Result<ExecOutcome, String>> {
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            shell.pump();
            if let Some(outcome) = shell.take_exec_outcome() {
                return Some(outcome);
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        None
    }

    fn debug_screen(shell: &Shell) -> String {
        let mut tail = shell
            .capture
            .as_ref()
            .map(|cap| sanitize_terminal_stream(&cap.raw))
            .unwrap_or_default();
        let chars: Vec<char> = tail.chars().collect();
        if chars.len() > 1500 {
            tail = chars[chars.len() - 1500..].iter().collect();
        }
        format!("{tail}\n--- screen ---\n{}", shell.screen_text())
    }

    #[test]
    fn direct_commands_run_one_by_one_in_the_pty_and_use_the_shell_prompt() {
        // Local interactive bash stands in for the remote shell. Commands are typed directly,
        // one line at a time, exactly like a user would type them; no markers or wrappers.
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
        let mut prompt = None;
        while Instant::now() < prompt_deadline {
            shell.pump();
            prompt = shell.current_prompt();
            if prompt.as_deref().map(|p| p.contains('$') || p.contains('#')).unwrap_or(false) {
                break;
            }
            std::thread::sleep(Duration::from_millis(40));
        }
        let prompt = prompt.expect("bash prompt must be visible before typing commands");
        assert!(prompt.len() <= 200, "unexpected prompt: {prompt}");

        let long_line = "L".repeat(500);
        let commands = vec![
            "printf 'FLUXGATE:test\\n-P PREROUTING ACCEPT\\n'".to_string(),
            "echo second line".to_string(),
            format!("echo {long_line}"),
        ];
        shell.execute_commands(&commands).unwrap();
        assert!(shell.is_busy());
        assert!(shell.execute_commands(&["echo too soon".into()]).is_err());
        let outcome = wait_for_outcome(&mut shell, Duration::from_secs(25))
            .unwrap_or_else(|| panic!("commands did not finish: {}", debug_screen(&shell)))
            .unwrap_or_else(|e| panic!("commands failed: {e}\n{}", debug_screen(&shell)));
        // Three commands were typed, so three separate outputs are returned.
        assert_eq!(outcome.outputs.len(), 3, "outputs: {:?}", outcome.outputs);
        assert!(outcome.outputs[0].contains("FLUXGATE:test"), "captured: {:?}", outcome.outputs);
        assert!(outcome.outputs[0].contains("-P PREROUTING ACCEPT"), "captured: {:?}", outcome.outputs);
        assert!(outcome.outputs[1].contains("second line"), "captured: {:?}", outcome.outputs);
        assert!(outcome.outputs[2].contains(&long_line), "long line lost: {:?}", outcome.outputs);
        assert!(!shell.is_busy());

        // Further confirmed commands reuse the same interactive shell session.
        for round in 2..=5 {
            let marker = format!("again{round}");
            shell.execute_commands(&[format!("echo {marker}")]).unwrap();
            let outcome = wait_for_outcome(&mut shell, Duration::from_secs(25))
                .unwrap_or_else(|| panic!("round {round} timed out: {}", debug_screen(&shell)))
                .unwrap_or_else(|e| panic!("round {round} failed: {e}\n{}", debug_screen(&shell)));
            assert!(outcome.output().contains(&marker), "round {round}: {:?}", outcome.outputs);
        }

        // A command may stop and wait for the user to type a password (like sudo does).
        // Typing into the terminal while the command is running lets it continue.
        shell
            .execute_commands(&["read -r -p 'Password: ' pw; echo got:$pw".to_string()])
            .unwrap();
        let wait_prompt = Instant::now() + Duration::from_secs(10);
        let mut saw_prompt = false;
        while Instant::now() < wait_prompt {
            shell.pump();
            let waiting = shell
                .capture
                .as_ref()
                .map(|cap| sanitize_terminal_stream(&cap.raw))
                .unwrap_or_default();
            if waiting.contains("Password:") {
                saw_prompt = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        assert!(saw_prompt, "password prompt never appeared: {}", debug_screen(&shell));
        assert!(shell.is_busy());
        shell.send(b"secret\r");
        let outcome = wait_for_outcome(&mut shell, Duration::from_secs(25))
            .unwrap_or_else(|| panic!("password command timed out: {}", debug_screen(&shell)))
            .unwrap_or_else(|e| panic!("password command failed: {e}\n{}", debug_screen(&shell)));
        assert!(outcome.output().contains("got:secret"), "captured: {:?}", outcome.outputs);
        assert!(!shell.is_busy());

        // A sudo-style error in the output is reported as a failure and stops the batch.
        shell
            .execute_commands(&[
                "echo 'sudo: a password is required'".to_string(),
                "echo after-failure".to_string(),
            ])
            .unwrap();
        let failed = wait_for_outcome(&mut shell, Duration::from_secs(25))
            .unwrap_or_else(|| panic!("failure round timed out: {}", debug_screen(&shell)));
        let error = failed.expect_err("sudo error output must fail the operation");
        assert!(error.contains("sudo: a password is required"), "{error}");
        assert!(!error.contains("after-failure"), "{error}");
        assert!(!shell.is_busy());
    }
}
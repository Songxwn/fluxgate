use eframe::egui::{self, pos2, vec2, Color32, Pos2, Rect, RichText, Stroke, Ui};
use std::{env, fs, path::PathBuf};

#[derive(Clone, Copy, PartialEq)]
pub struct Preferences {
    pub english: bool,
    pub dark: bool,
    pub motion: bool,
}

impl Default for Preferences {
    fn default() -> Self {
        Self {
            english: false,
            dark: true,
            motion: true,
        }
    }
}

impl Preferences {
    fn root() -> Option<PathBuf> {
        Some(if cfg!(windows) {
            PathBuf::from(env::var_os("APPDATA")?)
        } else if cfg!(target_os = "macos") {
            PathBuf::from(env::var_os("HOME")?).join("Library/Application Support")
        } else {
            env::var_os("XDG_CONFIG_HOME")
                .map(PathBuf::from)
                .or_else(|| Some(PathBuf::from(env::var_os("HOME")?).join(".config")))?
        })
    }

    pub(crate) fn path() -> Option<PathBuf> {
        Some(Self::root()?.join("FluxGate/appearance.conf"))
    }

    pub fn load() -> Self {
        let data = Self::path()
            .and_then(|p| fs::read_to_string(p).ok())
            .unwrap_or_default();
        Self {
            english: data.lines().any(|s| s == "language=en"),
            dark: !data.lines().any(|s| s == "theme=light"),
            motion: !data.lines().any(|s| s == "motion=off"),
        }
    }

    pub fn save(self) -> std::io::Result<()> {
        let path = Self::path().ok_or_else(|| std::io::Error::other("Missing config directory"))?;
        fs::create_dir_all(path.parent().unwrap())?;
        fs::write(
            path,
            format!(
                "language={}\ntheme={}\nmotion={}\n",
                self.t("zh", "en"),
                if self.dark { "dark" } else { "light" },
                if self.motion { "on" } else { "off" }
            ),
        )
    }

    pub fn t<'a>(self, zh: &'a str, en: &'a str) -> &'a str {
        if self.english {
            en
        } else {
            zh
        }
    }

    pub fn message(self, text: &str) -> String {
        if self.english {
            // Only translate application prefixes, never the server's output or user arguments.
            for &(prefix, translation) in MESSAGES {
                if let Some(rest) = text.strip_prefix(prefix) {
                    return format!("{translation}{rest}");
                }
            }
        }
        text.to_owned()
    }

    pub fn apply(self, ctx: &egui::Context) {
        let mut style = egui::Style::default();
        let mut v = if self.dark {
            egui::Visuals::dark()
        } else {
            egui::Visuals::light()
        };
        let pair = |light, dark| if self.dark { dark } else { light };
        let surface = pair(rgb(0xffffff), rgb(0x131d35));
        let border = Stroke::new(1.0_f32, pair(rgb(0xdbe3f1), rgb(0x2c3e60)));
        let ink = pair(rgb(0x1f2d46), rgb(0xe4edff));
        v.window_fill = surface;
        v.panel_fill = surface;
        v.window_stroke = border;
        v.extreme_bg_color = pair(rgb(0xf3f7fd), rgb(0x0a1324));
        v.faint_bg_color = pair(rgb(0xf4f8fd), rgb(0x1a2945));
        v.selection.bg_fill = pair(rgb(0xdbe8ff), rgb(0x263f76));
        v.selection.stroke = Stroke::new(1.5_f32, pair(rgb(0x225acc), rgb(0x8fd8ff)));
        v.hyperlink_color = pair(rgb(0x1f5bd8), rgb(0x7cd8ff));
        v.widgets.noninteractive.bg_stroke = border;
        v.widgets.noninteractive.fg_stroke.color = ink;
        v.widgets.inactive.bg_fill = v.extreme_bg_color;
        v.widgets.inactive.weak_bg_fill = v.faint_bg_color;
        v.widgets.inactive.bg_stroke = border;
        v.widgets.inactive.fg_stroke.color = ink;
        for w in [
            &mut v.widgets.active,
            &mut v.widgets.hovered,
            &mut v.widgets.open,
        ] {
            w.bg_fill = v.selection.bg_fill;
            w.weak_bg_fill = v.selection.bg_fill;
            w.bg_stroke = v.selection.stroke;
            w.fg_stroke.color = ink;
        }
        for w in [
            &mut v.widgets.active,
            &mut v.widgets.hovered,
            &mut v.widgets.open,
            &mut v.widgets.inactive,
        ] {
            w.corner_radius = 8.into();
        }
        style.visuals = v;
        style.animation_time = 0.16;
        style.spacing.button_padding = vec2(12., 7.);
        style.spacing.item_spacing = vec2(9., 8.);
        style.spacing.interact_size.y = 30.;
        style.spacing.text_edit_width = 220.;
        for font in style.text_styles.values_mut() {
            font.size += 2.;
        }
        let theme = if self.dark {
            egui::Theme::Dark
        } else {
            egui::Theme::Light
        };
        ctx.set_style_of(theme, style);
        ctx.set_theme(theme);
    }

    pub fn header(&mut self, ui: &mut Ui, workspace: &mut usize, busy: bool, time: f32) {
        let motion = self.motion;
        let t = if motion { time } else { 0.0 };
        let ink = ui.visuals().text_color();
        ui.horizontal_centered(|ui| {
            let (rect, _) = ui.allocate_exact_size(vec2(38., 38.), egui::Sense::hover());
            let p = ui.painter();
            p.rect_filled(rect, 11, rgb(0x221856));
            p.rect_filled(
                Rect::from_min_max(
                    pos2(rect.left(), rect.top()),
                    pos2(rect.right(), rect.center().y),
                ),
                11,
                rgb(0x2d2170),
            );
            p.rect_stroke(
                rect,
                11,
                Stroke::new(1.0_f32, with_alpha(rgb(0x8be9ff), 0.45)),
                egui::StrokeKind::Inside,
            );
            // Two opposing flow arrows: the visual signature of FluxGate.
            let aqua = rgb(0x72f5e2);
            let white = rgb(0xf4f8ff);
            p.rect_filled(
                Rect::from_min_max(
                    rect.left_top() + vec2(7., 10.),
                    rect.left_top() + vec2(23., 15.),
                ),
                2,
                aqua,
            );
            p.add(egui::Shape::convex_polygon(
                vec![
                    rect.left_top() + vec2(23., 7.),
                    rect.left_top() + vec2(32., 12.5),
                    rect.left_top() + vec2(23., 18.),
                ],
                aqua,
                Stroke::NONE,
            ));
            p.rect_filled(
                Rect::from_min_max(
                    rect.left_top() + vec2(15., 23.),
                    rect.left_top() + vec2(31., 28.),
                ),
                2,
                white,
            );
            p.add(egui::Shape::convex_polygon(
                vec![
                    rect.left_top() + vec2(15., 20.),
                    rect.left_top() + vec2(6., 25.5),
                    rect.left_top() + vec2(15., 31.),
                ],
                white,
                Stroke::NONE,
            ));
            p.circle_filled(rect.left_top() + vec2(19., 19.), 2.2, rgb(0xc2a8ff));
            if motion {
                // A soft highlight glides across the logo tile every few seconds.
                let phase = (t / 2.6).fract();
                let x = rect.left() - 18.0 + phase * (rect.width() + 36.0);
                let shine = vec![
                    pos2(x, rect.top()),
                    pos2(x + 9.0, rect.top()),
                    pos2(x - 3.0, rect.bottom()),
                    pos2(x - 12.0, rect.bottom()),
                ];
                let clip = p.with_clip_rect(Rect::from_x_y_ranges(
                    rect.x_range(),
                    egui::Rangef::new(rect.top() + 6.0, rect.bottom() - 6.0),
                ));
                let _ = clip.add(egui::Shape::convex_polygon(
                    shine,
                    with_alpha(Color32::WHITE, 0.24),
                    Stroke::NONE,
                ));
            }
            ui.add_space(4.);
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 0.0;
                ui.label(RichText::new("FLUX").size(21.).strong().color(ink));
                ui.label(
                    RichText::new("GATE")
                        .size(21.)
                        .strong()
                        .color(if self.dark {
                            rgb(0x72f5e2)
                        } else {
                            rgb(0x00786c)
                        }),
                );
            });
            ui.weak(concat!("v", env!("CARGO_PKG_VERSION")));
            ui.add_space(16.);
            let label = if self.english { "NAT DECK" } else { "NAT 控制台" };
            ui.weak(label);
            if busy {
                let pulse = if motion {
                    0.45 + 0.55 * (t * 6.0).sin().abs()
                } else {
                    0.9
                };
                ui.colored_label(accent(ui).gamma_multiply(pulse), "●");
                ui.weak(self.t("SSH 执行中", "SSH busy"));
            }
            ui.add_space(12.);
            ui.selectable_value(
                workspace,
                0,
                RichText::new(self.t("规则编辑", "Rules")).strong(),
            );
            ui.selectable_value(
                workspace,
                1,
                RichText::new(self.t("交互 Shell", "Shell")).strong(),
            );
            let light = self.t("浅色", "Light");
            let dark = self.t("深色", "Dark");
            let motion_label = self.t("动效", "Motion");
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                ui.checkbox(&mut self.motion, motion_label);
                ui.separator();
                ui.selectable_value(&mut self.dark, true, dark);
                ui.selectable_value(&mut self.dark, false, light);
                ui.separator();
                ui.selectable_value(&mut self.english, true, "English");
                ui.selectable_value(&mut self.english, false, "中文");
            });
        });
    }
}

pub fn rgb(n: u32) -> Color32 {
    Color32::from_rgb((n >> 16) as u8, (n >> 8) as u8, n as u8)
}

pub fn accent(ui: &Ui) -> Color32 {
    if ui.visuals().dark_mode {
        rgb(0x5eead4)
    } else {
        rgb(0x00786c)
    }
}

pub fn danger(ui: &Ui) -> Color32 {
    if ui.visuals().dark_mode {
        rgb(0xff8fa3)
    } else {
        rgb(0xb62846)
    }
}

pub fn warn(ui: &Ui) -> Color32 {
    if ui.visuals().dark_mode {
        rgb(0xffd479)
    } else {
        rgb(0x9a5b00)
    }
}

pub fn violet(ui: &Ui) -> Color32 {
    if ui.visuals().dark_mode {
        rgb(0xb9a2ff)
    } else {
        rgb(0x5b3fd6)
    }
}

pub fn blue(ui: &Ui) -> Color32 {
    if ui.visuals().dark_mode {
        rgb(0x7bbcff)
    } else {
        rgb(0x1f55c9)
    }
}

pub fn card(ui: &Ui) -> egui::Frame {
    let fill = ui.visuals().panel_fill;
    // Slightly translucent so the drifting background glows show through.
    let alpha = if ui.visuals().dark_mode { 232 } else { 242 };
    egui::Frame::new()
        .fill(Color32::from_rgba_unmultiplied(
            fill.r(),
            fill.g(),
            fill.b(),
            alpha,
        ))
        .stroke(ui.visuals().window_stroke)
        .corner_radius(16)
        .inner_margin(20)
}

pub fn with_alpha(color: Color32, alpha: f32) -> Color32 {
    Color32::from_rgba_unmultiplied(
        color.r(),
        color.g(),
        color.b(),
        (alpha.clamp(0.0, 1.0) * 255.0).round() as u8,
    )
}

/// A smooth radial/elliptical falloff built from a triangle fan with vertex colours.
fn glow_mesh(center: Pos2, rx: f32, ry: f32, color: Color32) -> egui::epaint::Mesh {
    let mut mesh = egui::epaint::Mesh::default();
    mesh.colored_vertex(center, color);
    let edge = with_alpha(color, 0.0);
    let n = 44usize;
    for i in 0..n {
        let a = std::f32::consts::TAU * i as f32 / n as f32;
        mesh.colored_vertex(center + vec2(a.cos() * rx, a.sin() * ry), edge);
    }
    for i in 0..n {
        let j = (i + 1) % n;
        mesh.add_triangle(0, 1 + i as u32, 1 + j as u32);
    }
    mesh
}

pub fn glow(painter: &egui::Painter, center: Pos2, radius: f32, color: Color32, strength: f32) {
    if strength <= 0.004 || radius <= 0.0 {
        return;
    }
    let c = with_alpha(color, strength * color.a() as f32 / 255.0);
    let _ = painter.add(egui::Shape::mesh(glow_mesh(center, radius, radius, c)));
}

/// Brand button with a soft halo that fades in on hover.
pub fn primary_button(ui: &mut Ui, enabled: bool, label: &str) -> bool {
    if !enabled {
        return ui.add_enabled(false, egui::Button::new(label)).clicked();
    }
    let dark = ui.visuals().dark_mode;
    let base = if dark { rgb(0x3d6df2) } else { rgb(0x2f63e0) };
    let hover = if dark { rgb(0x5a8cff) } else { rgb(0x4a80f0) };
    let active = if dark { rgb(0x2c58d4) } else { rgb(0x214fc2) };
    let halo = if dark { rgb(0x6aa8ff) } else { rgb(0x305fd4) };
    let slot = ui.painter().add(egui::Shape::Noop);
    let response = ui
        .scope(|ui| {
            let v = &mut ui.style_mut().visuals.widgets;
            v.inactive.weak_bg_fill = base;
            v.hovered.weak_bg_fill = hover;
            v.active.weak_bg_fill = active;
            v.inactive.bg_stroke = Stroke::NONE;
            v.hovered.bg_stroke = Stroke::new(1.0_f32, with_alpha(Color32::WHITE, 0.28));
            v.active.bg_stroke = Stroke::new(1.0_f32, with_alpha(Color32::WHITE, 0.16));
            ui.add(egui::Button::new(
                RichText::new(label).color(Color32::WHITE).strong(),
            ))
        })
        .inner;
    let t = ui
        .ctx()
        .animate_bool_with_time(response.id.with("halo"), response.hovered(), 0.22);
    if t > 0.01 {
        let rect = response.rect;
        let mesh = glow_mesh(
            rect.center(),
            rect.width() * 0.62,
            rect.height() * 1.05,
            with_alpha(halo, 0.5 * t),
        );
        ui.painter().set(slot, egui::Shape::mesh(mesh));
    }
    response.clicked()
}

/// Soft colour blobs and a faint perspective grid that drift behind the main card.
pub fn ambient(ui: &Ui, time: f32) {
    let rect = ui.max_rect();
    let dark = ui.visuals().dark_mode;
    let p = ui.painter().with_clip_rect(rect);
    let w = rect.width().max(1.0);
    let h = rect.height().max(1.0);
    let blue_c = ui.visuals().selection.stroke.color;
    let teal = accent(ui);
    let violet_c = if dark { rgb(0x7c5cff) } else { rgb(0x7c6cf0) };
    let k = if dark { 0.24 } else { 0.13 };
    let t = time;
    let c1 = rect.left_top()
        + vec2(
            w * (0.22 + 0.10 * (t * 0.23).sin()),
            h * (0.18 + 0.08 * (t * 0.31).cos()),
        );
    let c2 = rect.left_top()
        + vec2(
            w * (0.80 + 0.09 * (t * 0.19).cos()),
            h * (0.82 + 0.10 * (t * 0.27).sin()),
        );
    let c3 = rect.left_top()
        + vec2(
            w * (0.55 + 0.16 * (t * 0.15).sin()),
            h * (0.42 + 0.14 * (t * 0.21).cos()),
        );
    glow(&p, c1, w * 0.36, blue_c, k * (0.85 + 0.15 * (t * 0.5).sin()));
    glow(
        &p,
        c2,
        w * 0.32,
        teal,
        k * 0.75 * (0.85 + 0.15 * (t * 0.43).cos()),
    );
    glow(&p, c3, w * 0.22, violet_c, k * 0.55);

    // Faint drifting dot grid adds depth without competing with the content.
    let grid_color = with_alpha(
        if dark { rgb(0x9fd8ff) } else { rgb(0x2e5ca8) },
        if dark { 0.075 } else { 0.06 },
    );
    let spacing = 34.0;
    let drift = if dark { (t * 5.0) % spacing } else { 0.0 };
    let mut y = rect.top() - spacing + drift;
    while y < rect.bottom() {
        let mut x = rect.left() + 9.0;
        while x < rect.right() {
            p.circle_filled(pos2(x, y), 1.05, grid_color);
            x += spacing;
        }
        y += spacing;
    }

    // A hairline horizon glow at the very top of the content area.
    if dark {
        let top = Rect::from_min_size(rect.left_top(), vec2(w, 60.0));
        for i in 0..10 {
            let a = (10 - i) as f32 / 10.0;
            let line_color = with_alpha(teal, 0.012 * a);
            p.hline(rect.x_range(), top.top() + i as f32 * 6.0, Stroke::new(6.0_f32, line_color));
        }
    }
}

/// A light beam sweeping along a hairline.
pub fn shimmer(painter: &egui::Painter, x0: f32, x1: f32, y: f32, color: Color32, time: f32) {
    if x1 <= x0 {
        return;
    }
    let w = 180.0_f32.min((x1 - x0) * 0.45);
    let phase = (time / 6.0).fract();
    let head = x0 - w + phase * (x1 - x0 + w);
    let mid = head + w * 0.5;
    let tail = head + w;
    let strength = (phase * std::f32::consts::PI).sin().max(0.2);
    let clear = with_alpha(color, 0.0);
    let mut mesh = egui::epaint::Mesh::default();
    for (x, c) in [
        (head, clear),
        (mid, color.gamma_multiply(strength)),
        (tail, clear),
    ] {
        mesh.colored_vertex(pos2(x, y - 1.2), c);
        mesh.colored_vertex(pos2(x, y + 1.2), c);
    }
    mesh.add_triangle(0, 2, 1);
    mesh.add_triangle(1, 2, 3);
    mesh.add_triangle(2, 4, 3);
    mesh.add_triangle(3, 4, 5);
    let _ = painter
        .with_clip_rect(Rect::from_x_y_ranges(
            egui::Rangef::new(x0, x1),
            egui::Rangef::new(y - 3.0, y + 3.0),
        ))
        .add(egui::Shape::mesh(mesh));
}

/// Animated diagram shown while no rules are loaded: packets travel the links,
/// nodes pulse and the hub rings turn.
pub fn network(ui: &mut Ui, time: f32) {
    let (rect, _) = ui.allocate_exact_size(vec2(330., 170.), egui::Sense::hover());
    let p = ui.painter().with_clip_rect(rect.expand(4.0));
    let c = rect.center();
    let dark = ui.visuals().dark_mode;
    let blue_c = ui.visuals().selection.stroke.color;
    let teal = accent(ui);
    let tau = std::f32::consts::TAU;
    let t = time;

    glow(&p, c, 150.0, blue_c, 0.10 + 0.04 * (t * 1.1).sin());

    let nodes = [
        (c + vec2(-122., -42.), blue_c, 0.0_f32, false),
        (c + vec2(-122., 42.), blue_c, 1.3, false),
        (c + vec2(122., -42.), teal, 2.1, true),
        (c + vec2(122., 42.), teal, 3.4, true),
    ];

    for (pos, color, phase, outgoing) in &nodes {
        let dir = (c - *pos).normalized();
        let start = *pos + dir * 15.0;
        let end = c - dir * 45.0;
        let pulse = 0.22 + 0.08 * (t * 1.6 + phase).sin();
        p.line_segment([start, end], Stroke::new(1.6_f32, color.gamma_multiply(pulse)));
        for k in 0..2 {
            let progress = (t * 0.42 + k as f32 * 0.5 + phase * 0.13).fract();
            let alpha = (std::f32::consts::PI * progress).sin();
            let (from, to) = if *outgoing {
                (end, start)
            } else {
                (start, end)
            };
            let at = from + (to - from) * progress;
            glow(&p, at, 14.0, *color, 0.65 * alpha);
            p.circle_filled(at, 3.0, color.gamma_multiply(0.3 + 0.7 * alpha));
        }
    }

    for (pos, color, phase, _) in &nodes {
        let pulse = 0.5 + 0.5 * (t * 2.0 + phase).sin();
        glow(&p, *pos, 26.0 + pulse * 6.0, *color, 0.18 + 0.14 * pulse);
        p.circle_stroke(
            *pos,
            12.0 + pulse * 2.5,
            Stroke::new(1.4_f32, color.gamma_multiply(0.35 + 0.35 * pulse)),
        );
        p.circle_filled(*pos, 5.0, *color);
    }

    let breathe = 0.5 + 0.5 * (t * 1.5).sin();
    for k in 0..2 {
        let phase = (t * 0.38 + k as f32 * 0.5).fract();
        p.circle_stroke(
            c,
            41.0 + phase * 44.0,
            Stroke::new(1.6_f32, teal.gamma_multiply((1.0 - phase) * 0.42)),
        );
    }
    glow(&p, c, 80.0 + breathe * 10.0, blue_c, 0.20 + 0.10 * breathe);

    for (ring, speed, color, base_alpha) in [
        (45.0_f32, 0.9_f32, blue_c, 0.70_f32),
        (51.0_f32, -0.55_f32, teal, 0.45_f32),
    ] {
        for k in 0..3 {
            let mut pts = Vec::with_capacity(11);
            for s in 0..=10 {
                let a = t * speed + k as f32 * tau / 3.0 + s as f32 / 10.0 * 0.72;
                pts.push(c + vec2(a.cos(), a.sin()) * ring);
            }
            let _ = p.add(egui::Shape::line(
                pts,
                Stroke::new(2.0_f32, color.gamma_multiply(base_alpha)),
            ));
        }
    }

    let hub = c + vec2(0.0, (t * 1.3).sin() * 1.6);
    p.circle_filled(hub, 35.0, if dark { rgb(0x14203a) } else { rgb(0xf4f8ff) });
    p.circle_stroke(hub, 35.0, Stroke::new(1.5_f32, blue_c.gamma_multiply(0.6)));
    for (y, color, flip) in [
        (-10.0_f32, rgb(0x7ef5dd), true),
        (10.0_f32, rgb(0x3f7bff), false),
    ] {
        let bar = Rect::from_center_size(
            hub + vec2(if flip { -4.0 } else { 4.0 }, y),
            vec2(27.0, 9.0),
        );
        p.rect_filled(bar, 4, color);
        let (bx, dir) = if flip {
            (bar.left() - 1.0, -1.0_f32)
        } else {
            (bar.right() + 1.0, 1.0_f32)
        };
        let head = vec![
            pos2(bx + dir * 11.0, hub.y + y),
            pos2(bx, hub.y + y - 8.0),
            pos2(bx, hub.y + y + 8.0),
        ];
        let _ = p.add(egui::Shape::convex_polygon(head, color, Stroke::NONE));
    }
}

/// A faux terminal window with a live typing cursor, shown before the shell starts.
pub fn terminal_art(ui: &mut Ui, time: f32) {
    let (rect, _) = ui.allocate_exact_size(vec2(420., 190.), egui::Sense::hover());
    let p = ui.painter().with_clip_rect(rect.expand(4.0));
    let frame = Rect::from_center_size(rect.center(), vec2(400., 170.));
    p.rect_filled(frame, 14, rgb(0x071021));
    p.rect_stroke(
        frame,
        14,
        Stroke::new(1.0_f32, with_alpha(rgb(0x8be9ff), 0.28)),
        egui::StrokeKind::Inside,
    );
    p.rect_filled(
        Rect::from_min_max(frame.left_top(), pos2(frame.right(), frame.top() + 30.0)),
        14,
        rgb(0x0e1b33),
    );
    for (i, color) in [rgb(0xff6b81), rgb(0xffd479), rgb(0x5eead4)].iter().enumerate() {
        p.circle_filled(frame.left_top() + vec2(18.0 + i as f32 * 14.0, 15.0), 4.0, *color);
    }
    p.text(
        frame.left_top() + vec2(72.0, 15.0),
        egui::Align2::LEFT_CENTER,
        "ops@edge-nat-01 — fluxgate shell",
        egui::FontId::proportional(12.0),
        rgb(0x7f93b5),
    );
    glow(
        &p,
        frame.center() + vec2(80.0, 20.0),
        150.0,
        rgb(0x5eead4),
        0.10 + 0.04 * (time * 1.3).sin(),
    );
    let mono = egui::FontId::monospace(14.0);
    let lines: [(&str, Color32); 4] = [
        ("$ ssh ops@203.0.113.10", rgb(0x9fd8ff)),
        ("Last login: edge-nat-01", rgb(0x6f84a8)),
        ("ops@edge-nat-01:~$ sudo -i", rgb(0xd9e7ff)),
        ("root@edge-nat-01:~# iptables -t nat -S", rgb(0x72f5e2)),
    ];
    let visible = if time <= 0.0 {
        lines.len()
    } else {
        ((time * 0.7) as usize % (lines.len() + 2)).min(lines.len())
    };
    for (i, (line, color)) in lines.iter().take(visible.max(1)).enumerate() {
        let y = frame.top() + 52.0 + i as f32 * 27.0;
        p.text(
            pos2(frame.left() + 20.0, y),
            egui::Align2::LEFT_CENTER,
            *line,
            mono.clone(),
            *color,
        );
        if i + 1 == visible.max(1) && (time * 2.4).sin() > -0.2 {
            let w = p
                .layout_no_wrap(line.to_string(), mono.clone(), *color)
                .size()
                .x;
            let cx = (frame.left() + 22.0 + w).min(frame.right() - 16.0);
            p.rect_filled(
                Rect::from_min_size(pos2(cx, y - 9.0), vec2(8.0, 17.0)),
                2,
                rgb(0x72f5e2),
            );
        }
    }
}

const MESSAGES: &[(&str, &str)] = &[
    (
        "请选择有效的私钥文件（绝对路径）",
        "Select an existing private key file using its absolute path.",
    ),
    (
        "请检查主机名和 SSH 登录名",
        "Check the host and SSH username.",
    ),
    ("端口应为 1–65535", "Port must be between 1 and 65535."),
    (
        "请填写跳板，例如 admin@bastion:22",
        "Enter a jump host, e.g. admin@bastion:22",
    ),
    ("无法运行 OpenSSH：", "Cannot run OpenSSH: "),
    ("SSH 请求尚未确认", "The SSH request has not been confirmed yet."),
    ("正在等待 SSH 返回…", "Waiting for SSH…"),
    ("SSH 工作线程中断，请重新读取", "SSH worker stopped. Reload rules."),
    ("SSH / 远端命令失败", "SSH / remote command failed"),
    ("远端输出不是 UTF-8", "Remote output is not UTF-8."),
    (
        "输出不是 iptables -S 格式，请检查 SSH 横幅或远端输出",
        "Expected iptables -S output. Check the SSH banner or remote output.",
    ),
    ("无法识别规则：", "Unrecognized rule: "),
    ("未收到链信息", "No chains returned."),
    ("端口无效：", "Invalid port: "),
    ("IPv4 地址无效：", "Invalid IPv4 address: "),
    ("端口范围顺序错误", "Port range is reversed."),
    ("协议无效", "Invalid protocol."),
    ("CIDR 前缀应为 0–32", "CIDR prefix must be 0–32."),
    ("网卡名无效", "Invalid interface name."),
    ("转换地址范围顺序错误", "Translated address range is reversed."),
    ("使用端口时请选择 tcp 或 udp", "Select TCP or UDP to use ports."),
    ("请填写规则参数", "Enter rule arguments."),
    ("这里只能填写匹配与动作参数：", "Only match and target arguments are allowed: "),
    ("不支持的操作参数：", "Unsupported argument: "),
    ("参数不能包含控制字符", "Arguments cannot contain control characters."),
    (
        "规则参数为空，无法精确匹配删除",
        "The rule specification is empty; exact-match deletion is impossible.",
    ),
    ("只能修改已从服务器读取的规则", "Only rules loaded from the server can be edited."),
    ("只能删除已从服务器读取的规则", "Only rules loaded from the server can be deleted."),
    ("修改规则时不能更换链", "A rule cannot move to another chain when edited."),
    ("不能替换未从服务器读取的规则", "A rule that was not loaded from the server cannot be replaced."),
    ("待应用变更已达上限", "The staged change limit was reached"),
    ("没有待应用的变更", "There are no staged changes to apply."),
    ("待应用脚本过长", "The staged script is too long; split it into smaller batches. "),
    (
        "规则参数为空，无法替换",
        "The rule specification is empty; the replacement is impossible.",
    ),
    ("请先读取规则", "Load the rules first."),
    ("请先停止当前执行", "Wait for the current SSH operation to finish."),
    ("请先应用或清空待应用变更", "Apply or clear the staged changes first."),
    ("已加入待应用队列", "Staged. Nothing runs until you preview and apply the batch."),
    ("已取消该项", "Removed from the staged queue."),
    ("规则没有变化", "The rule is unchanged."),
    ("待应用队列已清空", "Staged queue cleared."),
    ("规则已过期，请先刷新并核对后再应用。", "The rules are stale. Refresh and verify before applying."),
    ("填写连接信息，点击「读取规则」并确认命令。", "Fill in the connection details, load the rules and confirm the command."),
    ("会话已载入，请读取规则。", "Session loaded. Load the rules to continue."),
    ("交互终端已启动。", "Interactive terminal started."),
    ("已断开交互终端。", "Interactive terminal disconnected."),
    ("已复制终端屏幕文本。", "Terminal screen copied."),
    ("已取消，未执行任何命令。", "Cancelled before execution. No command was run."),
    ("规则参数无效：", "Invalid rule arguments: "),
    (
        "已应用到运行中的规则。请刷新规则核对，再保存到持久化文件。",
        "Rules updated. Refresh to verify, then save them to the persistence file.",
    ),
    (
        "批量规则已应用。请刷新规则核对，再保存到持久化文件。",
        "Batch applied. Refresh to verify, then save to the persistence file.",
    ),
    ("已保存全部 IPv4 表：", "Saved all IPv4 tables to "),
    ("连接或表已切换，请读取规则。", "Connection or table changed. Load rules to continue."),
    ("终端进程已结束：", "Terminal process ended: "),
    ("无法启动本地 OpenSSH：", "Cannot start local OpenSSH: "),
    ("无法打开伪终端：", "Cannot open the pseudo terminal: "),
    ("无法读取终端输出：", "Cannot read terminal output: "),
    ("无法连接终端标准输入：", "Cannot open the terminal input stream: "),
    (
        "成对规则协议需为 tcp 或 udp",
        "A paired rule must use TCP or UDP.",
    ),
    (
        "请填写完整的成对规则：源 IP、外部目的 IP、外部端口、内部主机、内部端口和 SNAT 源地址",
        "Complete the NAT pair: source IP, external destination IP, external port, internal host, internal port and SNAT address.",
    ),
    (
        "外部端口和内部端口需为 1–65535 的单个端口",
        "External and internal ports must each be a single port from 1 to 65535.",
    ),
    ("内部主机需为单个 IPv4 地址", "The internal host must be a single IPv4 address."),
    ("单条规则命令过长", "A single rule command is too long; shorten the comment or arguments. "),
    ("命令中存在过长的一行", "A rule line is too long; shorten the comment or arguments. "),
    (
        "交互 Shell 未连接或已结束，请重新连接并完成登录后再试。",
        "The interactive Shell is not connected or has ended. Reconnect, complete login and try again.",
    ),
    (
        "交互 Shell 中已有命令正在执行，请等待完成。",
        "Another command is already running in the interactive Shell; wait for it to finish.",
    ),
    (
        "规则文本与执行标记冲突，请稍后重试。",
        "The rule text collides with an execution marker; try again.",
    ),
    (
        "在交互 Shell 中未检测到命令开始标记。请确认已完成登录（含 OTP / 堡垒机资产选择）并停在目标 Linux 主机的 Shell 提示符后再试。",
        "No command start marker appeared in the interactive Shell. Finish logging in (including OTP / bastion asset selection) and wait for the target Linux host's shell prompt, then try again.",
    ),
    (
        "在交互 Shell 中执行命令超时，已中止。",
        "The command timed out in the interactive Shell and was aborted.",
    ),
    ("交互 Shell 已结束，命令未完成。", "The interactive Shell ended before the command completed."),
    ("交互 Shell 已断开，命令未完成。", "The interactive Shell was disconnected before the command completed."),
    ("交互 Shell 已关闭，命令未完成。", "The interactive Shell was closed before the command completed."),
    (
        "交互 Shell 未连接或正忙，请先点击「连接 SSH」并完成登录后再试。",
        "The interactive Shell is not connected or is busy. Connect SSH, complete login and try again.",
    ),
    (
        "交互 Shell 未连接，请先点击「连接 SSH」并完成登录后再试。",
        "The interactive Shell is not connected. Connect SSH, complete login and try again.",
    ),
    (
        "连接信息已变更，请点击「连接 SSH」重新登录后再读取规则。",
        "Connection settings changed. Connect SSH again, complete login, then load the rules.",
    ),
    ("规则表已切换，请读取该表的规则。", "Table changed. Load the rules for this table."),
    (
        "会话已载入，请点击「连接 SSH」完成登录。",
        "Session loaded. Connect SSH and complete login.",
    ),
    (
        "已将成对规则（DNAT + SNAT）加入待应用队列。",
        "Staged the DNAT + SNAT pair. Nothing runs until you preview and apply the batch.",
    ),
    ("成对规则没有变化。", "The pair is unchanged."),
    (
        "已加入待应用队列：成对删除 DNAT + SNAT。",
        "Staged a paired DNAT + SNAT deletion.",
    ),
    ("已取消该项（成对删除）。", "Paired deletion removed from the queue."),
    ("没有可执行的命令。", "There is no command to run."),
    ("单条命令过长（", "Command line is too long ("),
    (
        "命令中包含换行或控制字符，无法在交互 Shell 中直接输入。",
        "The command contains a line break or control character and cannot be typed directly into the interactive Shell.",
    ),
    (
        "无法识别当前 Shell 提示符。请确认已完成登录（含 OTP / 堡垒机资产选择）并停在目标 Linux 主机的 Shell 提示符后再试。",
        "Could not recognise the current Shell prompt. Finish logging in (including OTP / bastion asset selection) and wait for the target Linux host's Shell prompt, then try again.",
    ),
    ("命令执行失败：", "Command failed: "),
    (
        "交互 Shell 未连接或已结束，请重新连接并完成登录后再试。",
        "The interactive Shell is not connected or has ended. Reconnect, complete login and try again.",
    ),
    (
        "正在交互 Shell 中直接输入已确认的命令… 如出现 sudo 密码提示，请在终端中输入。",
        "Typing the confirmed commands directly into the interactive Shell… If sudo asks for a password, type it in the terminal.",
    ),
    (
        "在交互 Shell 中执行命令超时，已中止。",
        "The command timed out in the interactive Shell and was interrupted.",
    ),
    (
        "会话已载入，请点击「连接 SSH」完成登录。",
        "Session loaded. Connect SSH and complete login.",
    ),
    (
        "连接信息已变更，请点击「连接 SSH」重新登录后再读取规则。",
        "Connection settings changed. Connect SSH again, complete login, then load the rules.",
    ),
    (
        "已复制导出的配置命令。",
        "Exported commands copied.",
    ),
    ("已保存配置命令：", "Saved configuration commands: "),
    ("保存配置文件失败", "Could not save the file"),
    ("持久化保存命令已执行：", "Persistence command finished for "),
    ("已保存全部 IPv4 表：", "Saved all IPv4 tables: "),
];

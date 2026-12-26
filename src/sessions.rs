use crate::{
    appearance::{danger, Preferences},
    remote::{Auth, Connection, Mode},
};
use eframe::egui::{self, Ui};
use std::{collections::BTreeMap, fs, io, path::PathBuf};

pub const TABLES: [&str; 5] = ["nat", "filter", "mangle", "raw", "security"];

#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub struct Profile {
    pub conn: Connection,
    pub table: String,
}

impl Default for Profile {
    fn default() -> Self {
        Self {
            conn: Connection {
                port: "22".into(),
                ..Default::default()
            },
            table: "nat".into(),
        }
    }
}

#[derive(Default)]
pub struct Sessions {
    items: BTreeMap<String, Profile>,
    name: String,
    error: Option<String>,
    saved: bool,
    confirm: bool,
    blocked: bool,
}

impl Sessions {
    fn path() -> io::Result<PathBuf> {
        Preferences::path()
            .map(|p| p.with_file_name("sessions.json"))
            .ok_or_else(|| io::Error::other("Missing config directory"))
    }

    pub fn load() -> Self {
        let path = match Self::path() {
            Ok(path) => path,
            Err(e) => {
                return Self {
                    blocked: true,
                    error: Some(e.to_string()),
                    ..Default::default()
                }
            }
        };
        let bytes = match fs::read(&path) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Self::default(),
            Err(e) => {
                return Self {
                    blocked: true,
                    error: Some(e.to_string()),
                    ..Default::default()
                }
            }
        };
        match serde_json::from_slice(&bytes).map_err(io::Error::other) {
            Ok(items) => Self {
                items,
                ..Default::default()
            },
            Err(e) => Self {
                blocked: true,
                error: Some(e.to_string()),
                ..Default::default()
            },
        }
    }

    fn write(&mut self, profile: Option<Profile>) -> io::Result<()> {
        let path = Self::path()?;
        self.write_to(path, profile)
    }

    pub fn changed(&mut self) {
        self.saved = false;
        self.confirm = false;
    }

    fn write_to(&mut self, path: PathBuf, profile: Option<Profile>) -> io::Result<()> {
        let dir = path.parent().ok_or_else(|| io::Error::other("Missing config directory"))?;
        fs::create_dir_all(dir)?;
        let mut next = self.items.clone();
        let key = self.name.trim().to_string();
        if let Some(p) = profile {
            next.insert(key, p);
        } else {
            next.remove(&key);
        }
        // Atomic replace so a crash can never truncate the saved sessions file.
        let mut tmp = tempfile::NamedTempFile::new_in(dir)?;
        serde_json::to_writer_pretty(&mut tmp, &next).map_err(io::Error::other)?;
        tmp.as_file().sync_all()?;
        tmp.persist(path).map_err(|e| e.error)?;
        self.items = next;
        self.name = self.name.trim().to_string();
        self.error = None;
        Ok(())
    }

    pub fn contains(&self, name: &str) -> bool {
        self.items.contains_key(name.trim())
    }

    pub fn profile(&self, name: &str) -> Option<Profile> {
        self.items.get(name.trim()).cloned()
    }

    pub fn names(&self) -> Vec<String> {
        self.items.keys().cloned().collect()
    }

    pub fn ui(&mut self, ui: &mut Ui, l: Preferences, conn: &Connection, table: &str) -> Option<Profile> {
        let mut selection = None;
        ui.horizontal(|ui| {
            ui.strong(format!("{} · {}", l.t("我的会话", "Sessions"), self.items.len()));
            if ui.small_button(l.t("新建", "New")).clicked() {
                self.name.clear();
                self.saved = false;
                self.confirm = false;
                selection = Some(Profile::default());
            }
        });
        if !self.items.is_empty() {
            egui::ComboBox::from_id_salt("sessions")
                .width(240.)
                .selected_text(l.t("打开已保存的会话…", "Open saved session…"))
                .show_ui(ui, |ui| {
                    for (name, p) in &self.items {
                        if ui
                            .selectable_label(self.name == *name, name)
                            .on_hover_text(format!(
                                "{}@{}:{} · {}",
                                p.conn.user, p.conn.host, p.conn.port, p.table
                            ))
                            .clicked()
                        {
                            self.name = name.clone();
                            selection = Some(p.clone());
                        }
                    }
                });
        }
        let response = ui.add(
            egui::TextEdit::singleline(&mut self.name)
                .desired_width(240.)
                .hint_text(l.t("会话名称，如 生产 NAT 网关", "Session name, e.g. edge-nat-01")),
        );
        if response.changed() || selection.is_some() {
            self.saved = false;
            self.confirm = false;
        }
        let exists = self.contains(&self.name);
        ui.horizontal_wrapped(|ui| {
            if ui
                .add_enabled(
                    !self.blocked
                        && selection.is_none()
                        && !self.name.trim().is_empty()
                        && !conn.host.trim().is_empty(),
                    egui::Button::new(if exists {
                        l.t("更新会话", "Update")
                    } else {
                        l.t("保存会话", "Save session")
                    }),
                )
                .clicked()
            {
                let mut config = conn.clone();
                if config.auth != Auth::Key {
                    config.key.clear();
                }
                if config.mode != Mode::Proxy {
                    config.proxy.clear();
                }
                let profile = Profile {
                    conn: config,
                    table: table.into(),
                };
                match self.write(Some(profile)) {
                    Ok(()) => {
                        self.saved = true;
                        self.confirm = false;
                    }
                    Err(e) => self.error = Some(e.to_string()),
                }
            }
            if exists && ui.small_button(l.t("删除", "Delete")).clicked() {
                self.confirm = !self.confirm;
            }
            if self.saved {
                ui.colored_label(crate::appearance::accent(ui), l.t("已保存", "Saved"));
            }
        });
        if self.confirm && ui.button(l.t("确认删除此会话", "Confirm deletion")).clicked() {
            match self.write(None) {
                Ok(()) => {
                    self.name.clear();
                    self.confirm = false;
                    self.saved = false;
                }
                Err(e) => self.error = Some(e.to_string()),
            }
        }
        ui.weak(l.t(
            "密码、口令不会写入会话文件；仅保存连接参数与私钥路径。",
            "Passwords and passphrases are never saved; only connection settings and the key path are stored.",
        ));
        if let Some(err) = &self.error {
            ui.colored_label(
                danger(ui),
                format!("{}: {err}", l.t("会话文件错误", "Session file error")),
            );
        }
        ui.separator();
        selection
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profiles_survive_update_and_deletion() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("sessions.json");
        let mut sessions = Sessions::default();
        sessions.name = "测试".into();
        sessions
            .write_to(file.clone(), Some(Profile::default()))
            .unwrap();
        sessions.name = "production".into();
        let mut p = Profile::default();
        p.conn.mode = Mode::Proxy;
        p.conn.auth = Auth::Key;
        p.conn.key = "/home/demo/.ssh/id_ed25519".into();
        p.conn.user = "alice".into();
        p.conn.host = "db.example.com".into();
        p.conn.proxy = "alice@bastion:22".into();
        sessions.write_to(file.clone(), Some(p.clone())).unwrap();
        p.conn.port = "2222".into();
        sessions.write_to(file.clone(), Some(p.clone())).unwrap();
        assert_eq!(sessions.items.len(), 2);
        sessions.name = "测试".into();
        sessions.write_to(file.clone(), None).unwrap();
        let loaded: BTreeMap<String, Profile> =
            serde_json::from_slice(&fs::read(&file).unwrap()).unwrap();
        assert_eq!(loaded.len(), 1);
        assert!(loaded["production"].conn == p.conn);
        assert_eq!(loaded["production"].table, "nat");
        assert!(!loaded.contains_key("测试"));
        // The file is plain JSON and never contains a password field.
        let text = fs::read_to_string(&file).unwrap();
        assert!(!text.contains("password"));
    }
}

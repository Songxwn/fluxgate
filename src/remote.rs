use std::process::{Command, Stdio};

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default, serde::Serialize, serde::Deserialize)]
pub enum Mode {
    #[default]
    Direct,
    Proxy,
}

#[derive(Clone, Copy, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
pub enum Auth {
    #[default]
    Agent,
    Password,
    Key,
}

#[derive(Clone, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
pub struct Connection {
    pub mode: Mode,
    pub host: String,
    pub user: String,
    pub port: String,
    pub proxy: String,
    pub auth: Auth,
    pub key: String,
}

/// A fully validated, non-interactive remote command that can be shown to the user
/// before a single SSH process is started.
pub struct Request {
    args: Vec<String>,
    command: String,
    script: String,
    interactive: bool,
}

fn valid_component(s: &str, extra: &str) -> bool {
    !s.is_empty()
        && !s.starts_with('-')
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || "._-".contains(c) || extra.contains(c))
}

impl Connection {
    fn validate(&self) -> Result<(), String> {
        if !valid_component(&self.host, ":") || !valid_component(&self.user, "@:+") {
            return Err("请检查主机名和 SSH 登录名".into());
        }
        if self.port.parse::<u16>().unwrap_or(0) == 0 {
            return Err("端口应为 1–65535".into());
        }
        if self.mode == Mode::Proxy && !valid_component(&self.proxy, "@:[]") {
            return Err("请填写跳板，例如 admin@bastion:22".into());
        }
        if self.auth == Auth::Key {
            let file = std::path::Path::new(&self.key);
            if !file.is_absolute()
                || !file.is_file()
                || self.key.chars().any(char::is_control)
                || self.key.to_ascii_lowercase().ends_with(".pub")
            {
                return Err("请选择有效的私钥文件（绝对路径）".into());
            }
        }
        Ok(())
    }

    fn build_args(&self, terminal: bool) -> Result<(Vec<String>, bool), String> {
        self.validate()?;
        let mut args: Vec<String> = Vec::new();
        if terminal {
            // The local ConPTY already provides a terminal; -tt makes the remote side use a PTY too.
            args.push("-tt".into());
        } else {
            args.extend(["-T".into(), "-n".into()]);
        }
        args.extend(
            [
                "-oStrictHostKeyChecking=yes",
                "-oConnectTimeout=12",
                "-oServerAliveInterval=10",
                "-oServerAliveCountMax=2",
            ]
            .into_iter()
            .map(String::from),
        );
        if !terminal {
            // Disable the local ~ escape filter so scripts travel verbatim.
            args.extend(["-e".into(), "none".into()]);
        }
        let interactive = self.auth != Auth::Agent;
        match self.auth {
            Auth::Agent => {
                if !terminal {
                    args.push("-oBatchMode=yes".into());
                }
            }
            Auth::Password => args.extend([
                "-oBatchMode=no".into(),
                // Prefer keyboard-interactive so password + OTP rounds stay in one prompt flow.
                "-oPreferredAuthentications=keyboard-interactive,password".into(),
                "-oPasswordAuthentication=yes".into(),
                // Accepted by current OpenSSH and by older 8.x clients as an alias.
                "-oChallengeResponseAuthentication=yes".into(),
                "-oPubkeyAuthentication=no".into(),
                "-oNumberOfPasswordPrompts=3".into(),
            ]),
            Auth::Key => {
                let preferred = if terminal {
                    "publickey,keyboard-interactive,password"
                } else {
                    "publickey"
                };
                args.extend([
                    "-oBatchMode=no".into(),
                    format!("-oPreferredAuthentications={preferred}"),
                    "-oPubkeyAuthentication=yes".into(),
                    "-oIdentitiesOnly=yes".into(),
                    "-oIdentityAgent=none".into(),
                    "-i".into(),
                    self.key.clone(),
                ]);
            }
        }
        if self.auth != Auth::Agent {
            args.extend(["-oControlMaster=no".into(), "-oControlPath=none".into()]);
        }
        args.extend(["-p".into(), self.port.clone()]);
        if self.mode == Mode::Proxy {
            args.extend(["-J".into(), self.proxy.clone()]);
        }
        args.extend(["-l".into(), self.user.clone(), self.host.clone()]);
        Ok((args, interactive))
    }

    /// Arguments for a direct interactive login shell inside the embedded terminal.
    pub fn terminal_args(&self) -> Result<Vec<String>, String> {
        Ok(self.build_args(true)?.0)
    }

    /// Builds the exact script that a remote write or read request will run under `sudo -n`.
    pub fn request(&self, script: String) -> Result<Request, String> {
        let (args, interactive) = self.build_args(false)?;
        // One privilege boundary covers pipelines, redirections and shell builtins too.
        let script = format!("export PATH=/usr/sbin:/usr/bin:/sbin:/bin\n{script}");
        let command = format!("sudo -n /bin/sh -ec {}", shell_words::quote(&script));
        Ok(Request {
            args,
            command,
            script,
            interactive,
        })
    }
}

fn prepare_ssh(
    args: Vec<String>,
    interactive: bool,
    password: zeroize::Zeroizing<String>,
) -> Result<(Command, Option<crate::askpass::Delivery>), String> {
    let mut ssh = Command::new("ssh");
    ssh.env_remove("FLUXGATE_CHANNEL")
        .env_remove("FLUXGATE_PROXY")
        .env_remove("FLUXGATE_TARGET")
        .env_remove("FLUXGATE_ASKPASS");
    let delivery = if !password.is_empty() && interactive {
        if args.iter().any(|a| a == "-J") {
            ssh.env("FLUXGATE_PROXY", "1");
        }
        let n = args.len();
        ssh.env("FLUXGATE_TARGET", format!("{}@{}", args[n - 2], args[n - 1]));
        Some(
            crate::askpass::offer(&mut ssh, password)
                .map_err(|e| format!("无法运行 OpenSSH：{e}"))?,
        )
    } else {
        None
    };
    if interactive {
        let exe = std::env::current_exe().map_err(|e| format!("无法运行 OpenSSH：{e}"))?;
        ssh.env("SSH_ASKPASS", exe)
            .env("SSH_ASKPASS_REQUIRE", "force")
            .env("FLUXGATE_ASKPASS", "1")
            .env_remove("SSH_ASKPASS_PROMPT");
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        ssh.creation_flags(0x08000000);
    }
    ssh.args(args);
    Ok((ssh, delivery))
}

impl Request {
    pub fn command(&self) -> &str {
        &self.command
    }

    /// Confirmation shows only the commands that touch iptables, never the local SSH options.
    pub fn preview(&self) -> String {
        let lines: Vec<&str> = self
            .script
            .lines()
            .filter(|line| line.trim_start().starts_with("iptables"))
            .collect();
        if lines.is_empty() {
            self.script.clone()
        } else {
            lines.join("\n")
        }
    }

    pub fn full_preview(&self) -> &str {
        &self.script
    }

    pub fn run(self, password: zeroize::Zeroizing<String>) -> Result<std::process::Output, String> {
        let Request {
            args,
            command,
            interactive,
            ..
        } = self;
        let (mut ssh, _delivery) = prepare_ssh(args, interactive, password)?;
        ssh.arg(command)
            .stdin(Stdio::null())
            .output()
            .map_err(|e| format!("无法运行 OpenSSH：{e}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules;

    fn key_path() -> String {
        std::env::current_exe()
            .unwrap()
            .to_string_lossy()
            .into_owned()
    }

    #[test]
    fn explicit_auth_is_separate_from_remote_script() {
        for mode in [Mode::Direct, Mode::Proxy] {
            let mut c = Connection {
                mode,
                host: "example.org".into(),
                port: "2222".into(),
                user: "ops".into(),
                proxy: "user@jump".into(),
                ..Default::default()
            };
            let script = rules::read("nat");
            let original = c.request(script.clone()).unwrap();
            assert!(!original.interactive);
            assert!(original.args.iter().any(|a| a == "-oBatchMode=yes"));
            if mode == Mode::Proxy {
                assert!(original
                    .args
                    .windows(2)
                    .any(|pair| pair[0] == "-J" && pair[1] == "user@jump"));
            }
            c.auth = Auth::Password;
            let password = c.request(script.clone()).unwrap();
            assert!(password.interactive);
            assert!(password
                .args
                .iter()
                .any(|s| s == "-oPubkeyAuthentication=no"));
            assert_eq!(original.command(), password.command());
            c.auth = Auth::Key;
            assert!(c.request(script.clone()).is_err());
            c.key = key_path();
            let key = c.request(script).unwrap();
            assert!(key
                .args
                .windows(2)
                .any(|pair| pair[0] == "-i" && pair[1] == c.key));
            assert!(key
                .args
                .iter()
                .any(|s| s == "-oPreferredAuthentications=publickey"));
            assert_eq!(key.command(), original.command());
            assert!(original.preview().contains("iptables -t nat -S"));
            assert!(!original.preview().contains("os="));
            assert!(!original.preview().contains("ssh "));
            assert!(original.full_preview().contains("os="));
            assert!(original.full_preview().contains("iptables -t nat -S"));
            assert!(original.command().starts_with("sudo -n /bin/sh -ec "));
            assert!(!original
                .args
                .iter()
                .any(|a| a.contains("StrictHostKeyChecking=no")));
        }
    }

    #[test]
    fn invalid_connection_fields_are_rejected() {
        let good = Connection {
            host: "db.example.org".into(),
            user: "ops".into(),
            port: "22".into(),
            proxy: "ops@bastion".into(),
            mode: Mode::Proxy,
            ..Default::default()
        };
        for bad in [
            Connection {
                host: "-oProxyCommand=calc".into(),
                ..good.clone()
            },
            Connection {
                user: "ops;rm".into(),
                ..good.clone()
            },
            Connection {
                port: "70000".into(),
                ..good.clone()
            },
            Connection {
                port: "22".into(),
                proxy: "-oProxyCommand=x".into(),
                ..good.clone()
            },
        ] {
            assert!(bad.request("true".into()).is_err());
        }
        let mut pubkey = good.clone();
        pubkey.auth = Auth::Key;
        pubkey.key = format!("{}.pub", key_path());
        assert!(pubkey.request("true".into()).is_err());
    }

    #[test]
    fn terminal_uses_a_pty_and_natural_auth_prompts() {
        let mut c = Connection {
            host: "example.org".into(),
            user: "ops".into(),
            port: "2222".into(),
            proxy: "ops@bastion:22".into(),
            mode: Mode::Proxy,
            ..Default::default()
        };
        let args = c.terminal_args().unwrap();
        assert!(args.iter().any(|a| a == "-tt"));
        assert!(!args.iter().any(|a| a == "-T" || a == "-n" || a == "-oBatchMode=yes"));
        assert!(args.windows(2).any(|p| p[0] == "-p" && p[1] == "2222"));
        assert!(args.windows(2).any(|p| p[0] == "-J" && p[1] == "ops@bastion:22"));
        c.auth = Auth::Password;
        let args = c.terminal_args().unwrap();
        assert!(args.iter().any(|a| a == "-oPreferredAuthentications=keyboard-interactive,password"));
        c.auth = Auth::Key;
        c.key = key_path();
        let args = c.terminal_args().unwrap();
        assert!(args.windows(2).any(|p| p[0] == "-i" && p[1] == c.key));
        assert!(args
            .iter()
            .any(|a| a == "-oPreferredAuthentications=publickey,keyboard-interactive,password"));
        // The terminal is a direct login shell, so it never carries a remote script or sudo prefix.
        assert!(!args.iter().any(|a| a.contains("sudo")));
    }

    #[test]
    fn batch_preview_lists_only_iptables_commands() {
        let c = Connection {
            host: "example.org".into(),
            user: "ops".into(),
            port: "22".into(),
            ..Default::default()
        };
        let actions = "iptables -t nat -A POSTROUTING -s 10.0.0.0/24 -j SNAT --to-source 192.0.2.1\niptables -t nat -D PREROUTING -p tcp --dport 80 -j DNAT --to-destination 10.0.0.2:8080";
        let req = c.request(rules::guarded("nat", "-P PREROUTING ACCEPT\n", actions)).unwrap();
        assert_eq!(req.preview(), actions);
        assert!(req.full_preview().contains("sha256sum"));
        assert!(req.full_preview().contains("Rules changed; refresh first"));
    }
}

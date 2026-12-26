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

/// A validated remote command that is always executed inside the interactive shell
/// session. It carries no local SSH invocation: the only SSH transport is the PTY shell.
pub struct Request {
    command: String,
    script: String,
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

    /// Arguments for the single interactive SSH login shell. Passwords, OTPs, key
    /// passphrases and bastion menus (e.g. JumpServer) are all handled inside that PTY.
    pub fn terminal_args(&self) -> Result<Vec<String>, String> {
        self.validate()?;
        let mut args: Vec<String> = Vec::new();
        // The local ConPTY already provides a terminal; -tt makes the remote side use a PTY too.
        args.push("-tt".into());
        args.extend(
            [
                "-oStrictHostKeyChecking=yes",
                "-oConnectTimeout=15",
                "-oServerAliveInterval=15",
                "-oServerAliveCountMax=4",
                "-oBatchMode=no",
            ]
            .into_iter()
            .map(String::from),
        );
        match self.auth {
            // Interactive agent/config login may still fall back to a password prompt in the PTY.
            Auth::Agent => {}
            Auth::Password => args.extend([
                // Prefer keyboard-interactive so password + OTP rounds share one prompt flow.
                "-oPreferredAuthentications=keyboard-interactive,password".into(),
                "-oPasswordAuthentication=yes".into(),
                // Accepted by current OpenSSH and by older 8.x clients as an alias.
                "-oChallengeResponseAuthentication=yes".into(),
                "-oPubkeyAuthentication=no".into(),
                "-oNumberOfPasswordPrompts=3".into(),
            ]),
            Auth::Key => args.extend([
                "-oPreferredAuthentications=publickey,keyboard-interactive,password".into(),
                "-oPubkeyAuthentication=yes".into(),
                "-oIdentitiesOnly=yes".into(),
                "-oIdentityAgent=none".into(),
                "-i".into(),
                self.key.clone(),
            ]),
        }
        if self.auth != Auth::Agent {
            args.extend(["-oControlMaster=no".into(), "-oControlPath=none".into()]);
        }
        args.extend(["-p".into(), self.port.clone()]);
        if self.mode == Mode::Proxy {
            args.extend(["-J".into(), self.proxy.clone()]);
        }
        args.extend(["-l".into(), self.user.clone(), self.host.clone()]);
        Ok(args)
    }

    /// Builds the remote script and its canonical `sudo -n` command. The script is not
    /// launched by a new SSH process; it is injected into the active interactive shell.
    pub fn request(&self, script: String) -> Result<Request, String> {
        self.validate()?;
        // One privilege boundary covers pipelines, redirections and shell builtins too.
        let script = format!("export PATH=/usr/sbin:/usr/bin:/sbin:/bin\n{script}");
        let command = format!("sudo -n /bin/sh -ec {}", shell_words::quote(&script));
        Ok(Request {
            command,
            script,
        })
    }
}

impl Request {
    pub fn command(&self) -> &str {
        &self.command
    }

    /// The exact shell script that is injected into the interactive shell on confirmation.
    pub fn script(&self) -> &str {
        &self.script
    }

    /// Confirmation shows only the commands that touch iptables.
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
    fn terminal_auth_options_follow_the_selected_method() {
        for mode in [Mode::Direct, Mode::Proxy] {
            let mut c = Connection {
                mode,
                host: "example.org".into(),
                port: "2222".into(),
                user: "ops".into(),
                proxy: "user@jump".into(),
                ..Default::default()
            };
            let args = c.terminal_args().unwrap();
            assert!(args.iter().any(|a| a == "-tt"));
            assert!(!args.iter().any(|a| a == "-T" || a == "-n" || a == "-oBatchMode=yes"));
            assert!(args.windows(2).any(|p| p[0] == "-p" && p[1] == "2222"));
            assert!(args.windows(2).any(|p| p[0] == "-l" && p[1] == "ops"));
            assert!(!args.iter().any(|a| a == "-oPubkeyAuthentication=no"));
            if mode == Mode::Proxy {
                assert!(args
                    .windows(2)
                    .any(|pair| pair[0] == "-J" && pair[1] == "user@jump"));
            } else {
                assert!(!args.iter().any(|a| a == "-J"));
            }
            // The terminal is a direct login shell: no remote script and no local sudo.
            assert!(!args.iter().any(|a| a.contains("sudo")));

            c.auth = Auth::Password;
            let args = c.terminal_args().unwrap();
            assert!(args
                .iter()
                .any(|s| s == "-oPreferredAuthentications=keyboard-interactive,password"));
            assert!(args.iter().any(|s| s == "-oPubkeyAuthentication=no"));
            assert!(args.iter().any(|s| s == "-oNumberOfPasswordPrompts=3"));

            c.auth = Auth::Key;
            assert!(c.terminal_args().is_err(), "missing key file must be rejected");
            c.key = key_path();
            let args = c.terminal_args().unwrap();
            assert!(args
                .windows(2)
                .any(|pair| pair[0] == "-i" && pair[1] == c.key));
            assert!(args
                .iter()
                .any(|s| s == "-oPreferredAuthentications=publickey,keyboard-interactive,password"));
            assert!(args.iter().any(|s| s == "-oIdentitiesOnly=yes"));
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
            assert!(bad.terminal_args().is_err());
            assert!(bad.request("true".into()).is_err());
        }
        let mut pubkey = good.clone();
        pubkey.auth = Auth::Key;
        pubkey.key = format!("{}.pub", key_path());
        assert!(pubkey.terminal_args().is_err());
        assert!(pubkey.request("true".into()).is_err());
        // A gateway with a custom SSH port (e.g. JumpServer on 2222) is just a direct login.
        let gateway = Connection {
            host: "jms.example.org".into(),
            user: "alice".into(),
            port: "2222".into(),
            auth: Auth::Password,
            ..Default::default()
        };
        let args = gateway.terminal_args().unwrap();
        assert!(args.windows(2).any(|p| p[0] == "-p" && p[1] == "2222"));
        assert!(args.windows(2).any(|p| p[0] == "-l" && p[1] == "alice"));
    }

    #[test]
    fn request_builds_a_sudo_script_that_is_injected_into_the_shell() {
        let c = Connection {
            host: "example.org".into(),
            user: "ops".into(),
            port: "22".into(),
            ..Default::default()
        };
        let script = rules::read("nat");
        let req = c.request(script.clone()).unwrap();
        assert!(req.command().starts_with("sudo -n /bin/sh -ec "));
        assert!(req.script().starts_with("export PATH=/usr/sbin:/usr/bin:/sbin:/bin\n"));
        assert!(req.script().contains("iptables -t nat -S"));
        assert!(req.preview().contains("iptables -t nat -S"));
        assert!(!req.preview().contains("os="));
        assert!(req.full_preview().contains("os="));
        assert!(!req.full_preview().contains("ssh "));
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
        let req = c
            .request(rules::guarded("nat", "-P PREROUTING ACCEPT\n", actions))
            .unwrap();
        assert_eq!(req.preview(), actions);
        assert!(req.full_preview().contains("sha256sum"));
        assert!(req.full_preview().contains("Rules changed; refresh first"));
    }
}

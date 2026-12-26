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

    /// Validates and wraps direct command lines that will be typed into the interactive Shell.
    pub fn request(&self, commands: Vec<String>) -> Result<Request, String> {
        self.validate()?;
        if commands.is_empty() {
            return Err("没有可执行的命令".into());
        }
        for command in &commands {
            if command.is_empty() || command.chars().any(char::is_control) {
                return Err("命令中包含换行或控制字符，无法在交互 Shell 中直接输入。".into());
            }
        }
        Ok(Request { commands })
    }
}

/// Direct shell command lines typed into the interactive SSH session, one at a time.
/// There is no wrapper script, marker command or `sudo -n`: sudo can prompt for a password
/// in the terminal like any normal interactive command.
pub struct Request {
    commands: Vec<String>,
}

impl Request {
    pub fn commands(&self) -> &[String] {
        &self.commands
    }

    /// Copyable text of all direct commands, one per line.
    pub fn command(&self) -> String {
        self.commands.join("\n")
    }

    /// Confirmation shows exactly these direct sudo commands; nothing is hidden.
    pub fn preview(&self) -> String {
        self.command()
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

    fn direct() -> Vec<String> {
        vec!["sudo iptables -t nat -S".to_string()]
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
            assert!(bad.request(direct()).is_err());
        }
        let mut pubkey = good.clone();
        pubkey.auth = Auth::Key;
        pubkey.key = format!("{}.pub", key_path());
        assert!(pubkey.terminal_args().is_err());
        assert!(pubkey.request(direct()).is_err());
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
    fn requests_are_direct_sudo_commands_without_wrappers() {
        let c = Connection {
            host: "example.org".into(),
            user: "ops".into(),
            port: "22".into(),
            ..Default::default()
        };
        let read = c.request(vec![rules::read("nat")]).unwrap();
        assert_eq!(read.commands(), ["sudo iptables -t nat -S"]);
        for forbidden in ["-n", "/bin/sh", "<<", "printf", "stty", "sha256sum"] {
            assert!(!read.command().contains(forbidden), "{forbidden}");
        }
        let commands = vec![
            "sudo iptables -t nat -A POSTROUTING -s 10.0.0.0/24 -j SNAT --to-source 192.0.2.1"
                .to_string(),
            "sudo iptables -t nat -D PREROUTING -p tcp --dport 80 -j DNAT --to-destination 10.0.0.2:8080"
                .to_string(),
        ];
        let batch = c.request(commands.clone()).unwrap();
        assert_eq!(batch.preview(), commands.join("\n"));
        assert!(c.request(Vec::new()).is_err());
        assert!(c.request(vec!["".into()]).is_err());
        assert!(c.request(vec!["echo one\necho two".into()]).is_err());
        assert!(c.request(vec!["echo one\recho two".into()]).is_err());
    }
}
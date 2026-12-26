use std::{collections::HashMap, net::Ipv4Addr};

/// The direct command typed into the interactive Shell to read one table.
pub fn read(table: &str) -> String {
    format!("sudo iptables -t {table} -S")
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum System {
    Debian,
    CentOS,
}

impl System {
    pub fn path(self) -> &'static str {
        match self {
            Self::Debian => "/etc/iptables/rules.v4",
            Self::CentOS => "/etc/sysconfig/iptables",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Debian => "Debian 11+",
            Self::CentOS => "CentOS 7+ / RHEL",
        }
    }

    /// Direct persistence command typed into the interactive Shell. sudo may prompt for a
    /// password in the terminal; the second sudo reuses the cached credentials.
    pub fn save_command(self) -> String {
        format!("sudo iptables-save | sudo tee {} > /dev/null", self.path())
    }
}

/// Extracts the `iptables -S` lines from captured terminal output, ignoring any sudo
/// password prompt, lecture text or other terminal noise, then parses them.
pub fn parse_s_output(text: &str) -> Result<(Vec<String>, Vec<Rule>), String> {
    let lines: Vec<&str> = text
        .lines()
        .map(str::trim_end)
        .filter(|line| {
            line.starts_with("-P ") || line.starts_with("-N ") || line.starts_with("-A ")
        })
        .collect();
    if lines.is_empty() {
        return Err("未收到链信息".into());
    }
    parse(&lines.join("\n"))
}
#[derive(Debug, Default, Clone, PartialEq)]
pub struct Rule {
    pub chain: String,
    pub number: usize,
    pub spec: String,
    pub target: String,
    pub proto: String,
    pub src: String,
    pub dst: String,
    pub sport: String,
    pub dport: String,
    pub input: String,
    pub output: String,
    pub to: String,
    pub comment: String,
    pub advanced: bool,
}

pub fn parse(text: &str) -> Result<(Vec<String>, Vec<Rule>), String> {
    let mut counts = HashMap::new();
    let mut chains = Vec::new();
    let mut rows = Vec::new();
    for line in text.lines() {
        let mut parts = line.splitn(3, ' ');
        let op = parts.next().unwrap_or_default();
        let chain = parts
            .next()
            .ok_or("输出不是 iptables -S 格式，请检查 SSH 横幅或远端输出")?;
        if matches!(op, "-P" | "-N") {
            chains.push(chain.to_owned());
            continue;
        }
        if op != "-A" || !chains.iter().any(|s| s == chain) {
            return Err(format!("无法识别规则：{line}"));
        }
        let number = counts.entry(chain).or_insert(0usize);
        *number += 1;
        let spec = parts.next().unwrap_or_default();
        let mut row = Rule {
            chain: chain.into(),
            number: *number,
            spec: spec.into(),
            ..Default::default()
        };
        let words = shell_words::split(spec).map_err(|e| e.to_string())?;
        let mut i = 0;
        while i < words.len() {
            let key = words[i].as_str();
            i += 1;
            let Some(value) = words.get(i) else {
                row.advanced = true;
                break;
            };
            let field = match key {
                "-p" => &mut row.proto,
                "-s" => &mut row.src,
                "-d" => &mut row.dst,
                "-i" => &mut row.input,
                "-o" => &mut row.output,
                "--sport" => &mut row.sport,
                "--dport" => &mut row.dport,
                "--to-source" | "--to-destination" => &mut row.to,
                "--comment" => &mut row.comment,
                "-j" => &mut row.target,
                "-m" if matches!(value.as_str(), "tcp" | "udp" | "comment") => {
                    i += 1;
                    continue;
                }
                _ => {
                    row.advanced = true;
                    continue;
                }
            };
            if !field.is_empty() {
                row.advanced = true;
            }
            field.clone_from(value);
            i += 1;
        }
        row.advanced |= !matches!(row.target.as_str(), "SNAT" | "DNAT") || row.form().is_err();
        rows.push(row);
    }
    if chains.is_empty() {
        return Err("未收到链信息".into());
    }
    Ok((chains, rows))
}

fn port(s: &str) -> Result<u16, String> {
    s.parse::<u16>()
        .ok()
        .filter(|n| *n > 0)
        .ok_or_else(|| format!("端口无效：{s}"))
}

fn ip(s: &str) -> Result<Ipv4Addr, String> {
    s.parse().map_err(|_| format!("IPv4 地址无效：{s}"))
}

fn ports(s: &str, sep: char) -> Result<(), String> {
    let (a, b) = s.split_once(sep).unwrap_or((s, s));
    if port(a)? > port(b)? {
        return Err("端口范围顺序错误".into());
    }
    Ok(())
}

impl Rule {
    pub fn new(target: &str) -> Self {
        let chain = match target {
            "SNAT" => "POSTROUTING",
            "DNAT" => "PREROUTING",
            _ => "INPUT",
        };
        Self {
            target: target.into(),
            chain: chain.into(),
            advanced: target.is_empty(),
            ..Default::default()
        }
    }

    fn form(&self) -> Result<Vec<String>, String> {
        let mut args = Vec::<String>::new();
        if !self.proto.is_empty() {
            if !matches!(self.proto.as_str(), "tcp" | "udp" | "icmp") {
                return Err("协议无效".into());
            }
            args.extend(["-p".into(), self.proto.clone()]);
        }
        for (flag, v) in [
            ("-s", &self.src),
            ("-d", &self.dst),
            ("-i", &self.input),
            ("-o", &self.output),
            ("--sport", &self.sport),
            ("--dport", &self.dport),
        ] {
            if v.is_empty() {
                continue;
            }
            match flag {
                "-s" | "-d" => {
                    let (addr, bits) = v.split_once('/').unwrap_or((v, "32"));
                    ip(addr)?;
                    if bits.parse::<u8>().unwrap_or(255) > 32 {
                        return Err("CIDR 前缀应为 0–32".into());
                    }
                }
                "-i" | "-o" => {
                    if v.len() > 15
                        || !v
                            .chars()
                            .all(|c| c.is_ascii_alphanumeric() || "-_.+".contains(c))
                    {
                        return Err("网卡名无效".into());
                    }
                }
                _ => ports(v, ':')?,
            }
            args.extend([flag.into(), v.clone()]);
        }
        if !self.comment.is_empty() {
            args.extend([
                "-m".into(),
                "comment".into(),
                "--comment".into(),
                self.comment.clone(),
            ]);
        }
        let (addr, mapping) = self.to.split_once(':').unwrap_or((&self.to, ""));
        let (first, last) = addr.split_once('-').unwrap_or((addr, addr));
        if ip(first)? > ip(last)? {
            return Err("转换地址范围顺序错误".into());
        }
        if self.to.contains(':') {
            ports(mapping, '-')?;
        }
        if !(self.sport.is_empty() && self.dport.is_empty() && mapping.is_empty())
            && !matches!(self.proto.as_str(), "tcp" | "udp")
        {
            return Err("使用端口时请选择 tcp 或 udp".into());
        }
        let flag = if self.target == "SNAT" {
            "--to-source"
        } else {
            "--to-destination"
        };
        args.extend([
            "-j".into(),
            self.target.clone(),
            flag.into(),
            self.to.clone(),
        ]);
        Ok(args)
    }

    /// Human-readable rule arguments for previews: the edited form for simple SNAT/DNAT
    /// rules, or the raw extended arguments for custom/advanced rules.
    pub fn rendered_spec(&self) -> String {
        if self.advanced {
            return self.spec.clone();
        }
        self.form()
            .map(|args| shell_words::join(&args))
            .unwrap_or_else(|_| self.spec.clone())
    }

    pub fn action(&self, table: &str, delete: bool) -> Result<String, String> {
        let op = if delete {
            "-D"
        } else if self.number > 0 {
            "-R"
        } else {
            "-A"
        };
        let mut args = vec![op.into(), self.chain.clone()];
        if delete {
            // Exact-match deletion: reuse the complete rule specification instead of a position.
            let words = shell_words::split(&self.spec).map_err(|e| e.to_string())?;
            if words.is_empty() {
                return Err("规则参数为空，无法精确匹配删除".into());
            }
            args.extend(words);
        } else if self.number > 0 {
            args.push(self.number.to_string());
        }
        if !delete {
            if self.advanced {
                let words = shell_words::split(&self.spec).map_err(|e| e.to_string())?;
                if words.is_empty() {
                    return Err("请填写规则参数".into());
                }
                for word in &words {
                    if word.starts_with('-')
                        && !word.starts_with("--")
                        && !matches!(
                            word.as_str(),
                            "-s" | "-d" | "-i" | "-o" | "-m" | "-p" | "-j" | "-g" | "-f"
                        )
                    {
                        return Err(format!("这里只能填写匹配与动作参数：{word}"));
                    }
                    if word.starts_with("--")
                        && [
                            "append",
                            "insert",
                            "replace",
                            "delete",
                            "flush",
                            "zero",
                            "list",
                            "policy",
                            "new-chain",
                            "rename-chain",
                            "table",
                            "modprobe",
                            "check",
                        ]
                        .iter()
                        .any(|name| {
                            name.starts_with(word[2..].split('=').next().unwrap_or_default())
                                || word[2..].starts_with(*name)
                        })
                    {
                        return Err(format!("不支持的操作参数：{word}"));
                    }
                }
                args.extend(words);
            } else {
                args.extend(self.form()?);
            }
        }
        if args.iter().any(|a| a.chars().any(char::is_control)) {
            return Err("参数不能包含控制字符".into());
        }
        Ok(format!("iptables -t {table} {}", shell_words::join(args)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn mixed_targets_keep_chain_positions() {
        let (_, rows) = parse("-P PREROUTING ACCEPT\n-P POSTROUTING ACCEPT\n-A PREROUTING -j RETURN\n-A POSTROUTING -j MASQUERADE\n-A PREROUTING -p tcp -m tcp --dport 443 -j DNAT --to-destination 10.0.0.2:8443\n").unwrap();
        assert!(rows[1].advanced);
        assert!(!rows[2].advanced);
        assert!(rows[2]
            .action("nat", false)
            .unwrap()
            .contains("-R PREROUTING 2"));
        assert!(rows[2].action("nat", true).unwrap().ends_with(
            "-D PREROUTING -p tcp -m tcp --dport 443 -j DNAT --to-destination 10.0.0.2:8443"
        ));
        let advanced = Rule {
            chain: "PREROUTING".into(),
            spec: "-s 192.0.2.10 -j RETURN".into(),
            advanced: true,
            ..Default::default()
        };
        assert_eq!(
            advanced.action("nat", true).unwrap(),
            "iptables -t nat -D PREROUTING -s 192.0.2.10 -j RETURN"
        );
    }
    #[test]
    fn deletion_uses_the_complete_rule_specification() {
        let (_, rows) = parse("-P POSTROUTING ACCEPT\n-A POSTROUTING -s 10.0.0.0/24 -o eth0 -j SNAT --to-source 192.0.2.1\n").unwrap();
        assert_eq!(
            rows[0].action("nat", true).unwrap(),
            "iptables -t nat -D POSTROUTING -s 10.0.0.0/24 -o eth0 -j SNAT --to-source 192.0.2.1"
        );
        let mut empty = Rule::new("SNAT");
        assert!(empty.action("nat", true).is_err());
        empty.spec = "-j SNAT --to-source 192.0.2.1".into();
        assert!(empty
            .action("nat", true)
            .unwrap()
            .ends_with("-D POSTROUTING -j SNAT --to-source 192.0.2.1"));
    }
    #[test]
    fn verify_translation_and_quoting() {
        let mut r = Rule::new("SNAT");
        r.to = "192.0.2.1:66000".into();
        r.proto = "udp".into();
        assert!(r.action("nat", false).is_err());
        r.to = "192.0.2.1".into();
        r.comment = "office ' LAN; $test".into();
        let args = shell_words::split(&r.action("nat", false).unwrap()).unwrap();
        assert!(args.contains(&r.comment));
        assert!(args.contains(&"--to-source".into()));
    }

    #[test]
    fn read_and_persistence_commands_are_direct_sudo_commands() {
        assert_eq!(read("nat"), "sudo iptables -t nat -S");
        assert_eq!(read("filter"), "sudo iptables -t filter -S");
        assert_eq!(
            System::Debian.save_command(),
            "sudo iptables-save | sudo tee /etc/iptables/rules.v4 > /dev/null"
        );
        assert_eq!(
            System::CentOS.save_command(),
            "sudo iptables-save | sudo tee /etc/sysconfig/iptables > /dev/null"
        );
        for command in [read("nat"), System::Debian.save_command(), System::CentOS.save_command()] {
            for forbidden in ["-n", "/bin/sh", "<<", "mktemp", "sha256sum", "stty"] {
                assert!(!command.contains(forbidden), "{forbidden} in {command}");
            }
        }
    }

    #[test]
    fn parse_s_output_ignores_sudo_prompts_and_lecture_text() {
        let text = "[sudo] password for alice: \r\n\
                    We trust you have received the usual lecture from the local System\r\n\
                    Administrator.\r\n\r\n\
                        #1) Respect the privacy of others.\r\n\
                    -P PREROUTING ACCEPT\r\n\
                    -A PREROUTING -p tcp -m tcp --dport 443 -j DNAT --to-destination 10.0.0.2:8443\r\n";
        let (chains, rows) = parse_s_output(text).unwrap();
        assert_eq!(chains, vec!["PREROUTING".to_string()]);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].dport, "443");
        assert_eq!(rows[0].to, "10.0.0.2:8443");
        let error = parse_s_output("sudo: a password is required").unwrap_err();
        assert!(error.contains("未收到链信息"));
    }
}

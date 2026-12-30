use std::{collections::HashMap, net::Ipv4Addr};

/// The direct view command typed into the interactive Shell: the iptables rule table with
/// packet/byte counters and line numbers.
pub fn view_command(table: &str) -> String {
    format!("sudo iptables -t {table} -L -vn --line")
}

/// The direct command that prints the exact rule specifications (`-S`) used for editing,
/// exact-match deletion and exporting configuration commands.
pub fn spec_command(table: &str) -> String {
    format!("sudo iptables -t {table} -S")
}

/// Both commands typed in order to read one table.
pub fn read(table: &str) -> Vec<String> {
    vec![view_command(table), spec_command(table)]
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
            Self::CentOS => "RHEL 7+",
        }
    }

    /// Direct persistence command typed into the interactive Shell. sudo may prompt for a
    /// password in the terminal.
    pub fn save_command(self) -> &'static str {
        match self {
            Self::Debian => "sudo netfilter-persistent save",
            Self::CentOS => "sudo service iptables save",
        }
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

/// One row of `iptables -t <table> -L -vn --line`: counters, target and the raw option text.
#[derive(Debug, Default, Clone, PartialEq)]
pub struct RowStat {
    pub pkts: String,
    pub bytes: String,
    pub target: String,
    pub proto: String,
    pub opt: String,
    pub input: String,
    pub output: String,
    pub source: String,
    pub destination: String,
    /// Everything after the destination column, e.g. `tcp dpt:51001 to:172.29.10.246:2307`.
    pub options: String,
}

#[derive(Debug, Default, Clone, PartialEq)]
pub struct ListingRow {
    pub chain: String,
    pub number: usize,
    pub stat: RowStat,
}

/// Parsed `iptables -L -vn --line` output (used for the counters and raw view of each rule).
#[derive(Debug, Default, Clone, PartialEq)]
pub struct Listing {
    pub chains: Vec<String>,
    pub rows: Vec<ListingRow>,
}

impl Listing {
    pub fn stat(&self, chain: &str, number: usize) -> Option<&RowStat> {
        self.rows
            .iter()
            .find(|row| row.chain == chain && row.number == number)
            .map(|row| &row.stat)
    }
}

/// Parses `iptables -t <table> -L -vn --line` output. Display only: the authoritative rule
/// specifications still come from `iptables -S`.
pub fn parse_listing(text: &str) -> Listing {
    let mut listing = Listing::default();
    let mut chain: Option<String> = None;
    for line in text.lines() {
        let line = line.trim_end();
        if let Some(rest) = line.strip_prefix("Chain ") {
            if let Some(name) = rest.split_whitespace().next() {
                chain = Some(name.to_owned());
                listing.chains.push(name.to_owned());
            }
            continue;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with("num ") || trimmed.starts_with("num\t") {
            continue;
        }
        let Some(current) = chain.as_deref() else {
            continue;
        };
        if let Some((number, stat)) = parse_listing_row(trimmed) {
            listing.rows.push(ListingRow {
                chain: current.to_owned(),
                number,
                stat,
            });
        } else if let Some(last) = listing.rows.last_mut() {
            // iptables wraps long option lists onto indented continuation lines.
            if !last.stat.options.is_empty() {
                last.stat.options.push(' ');
            }
            last.stat.options.push_str(trimmed);
        }
    }
    listing
}

fn parse_listing_row(line: &str) -> Option<(usize, RowStat)> {
    let tokens: Vec<&str> = line.split_whitespace().collect();
    if tokens.len() < 9 || !tokens[0].chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    let number: usize = tokens[0].parse().ok()?;
    let prot_like = |s: &str| {
        matches!(
            s,
            "all" | "tcp" | "udp" | "icmp" | "icmpv6" | "ipv6-icmp" | "esp" | "ah" | "sctp"
                | "udplite" | "mh" | "gre" | "ipv6-esp" | "ipv6-ah"
        ) || (!s.is_empty() && s.chars().all(|c| c.is_ascii_digit()))
    };
    // The opt column is `--` (or a fragment flag such as `f`, `!f`, `-f`).
    let opt_like = |s: &str| {
        !s.is_empty() && s.len() <= 3 && s.chars().all(|c| c == '-' || c == '!' || c == 'f')
    };
    // Rules without `-j` have an empty target column; detect that from the protocol column.
    let (target, proto, opt, start) = if tokens.len() > 4 && prot_like(tokens[3]) && opt_like(tokens[4])
    {
        (
            String::new(),
            tokens[3].to_owned(),
            tokens[4].to_owned(),
            5,
        )
    } else {
        if tokens.len() < 10 {
            return None;
        }
        (
            tokens[3].to_owned(),
            tokens[4].to_owned(),
            tokens[5].to_owned(),
            6,
        )
    };
    let rest = tokens.get(start..)?;
    if rest.len() < 4 {
        return None;
    }
    Some((
        number,
        RowStat {
            pkts: tokens[1].to_owned(),
            bytes: tokens[2].to_owned(),
            target,
            proto,
            opt,
            input: rest[0].to_owned(),
            output: rest[1].to_owned(),
            source: rest[2].to_owned(),
            destination: rest[3].to_owned(),
            options: rest[4..].join(" "),
        },
    ))
}

/// Builds the configuration commands for a loaded table: one direct `sudo iptables`
/// command per chain policy, custom chain and rule, in an order that can be replayed
/// (policies first, then custom chains, then rules in their original chain order).
pub fn export_commands(table: &str, dump: &str) -> Vec<String> {
    let safe = |s: &str| {
        !s.is_empty() && !s.chars().any(|c| c.is_whitespace() || c.is_control())
    };
    let mut policies = Vec::new();
    let mut new_chains = Vec::new();
    let mut rules = Vec::new();
    for line in dump.lines() {
        let line = line.trim_end();
        let mut parts = line.splitn(3, ' ');
        let op = parts.next().unwrap_or_default();
        match op {
            "-P" => {
                let Some(chain) = parts.next() else { continue };
                let policy = parts.next().unwrap_or_default().trim();
                if safe(chain) && safe(policy) {
                    policies.push(format!("sudo iptables -t {table} -P {chain} {policy}"));
                }
            }
            "-N" => {
                if let Some(chain) = parts.next() {
                    if safe(chain) {
                        new_chains.push(format!("sudo iptables -t {table} -N {chain}"));
                    }
                }
            }
            "-A" => {
                let Some(chain) = parts.next() else { continue };
                if !safe(chain) {
                    continue;
                }
                let spec = parts.next().unwrap_or_default();
                let Ok(words) = shell_words::split(spec) else {
                    continue;
                };
                if words.is_empty() {
                    continue;
                }
                rules.push(format!(
                    "sudo iptables -t {table} -A {chain} {}",
                    shell_words::join(&words)
                ));
            }
            _ => {}
        }
    }
    policies.extend(new_chains);
    policies.extend(rules);
    policies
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
        assert_eq!(
            read("nat"),
            vec![
                "sudo iptables -t nat -L -vn --line".to_string(),
                "sudo iptables -t nat -S".to_string(),
            ]
        );
        assert_eq!(view_command("nat"), "sudo iptables -t nat -L -vn --line");
        assert_eq!(view_command("filter"), "sudo iptables -t filter -L -vn --line");
        assert_eq!(spec_command("nat"), "sudo iptables -t nat -S");
        assert_eq!(System::Debian.save_command(), "sudo netfilter-persistent save");
        assert_eq!(System::CentOS.save_command(), "sudo service iptables save");
        for command in read("nat")
            .into_iter()
            .chain([
                System::Debian.save_command().to_string(),
                System::CentOS.save_command().to_string(),
            ])
        {
            for forbidden in ["-n /", "/bin/sh", "<<", "mktemp", "sha256sum", "stty", "| sudo tee"] {
                assert!(!command.contains(forbidden), "{forbidden} in {command}");
            }
        }
    }

    const LISTING: &str = "Chain PREROUTING (policy ACCEPT 12 packets, 720 bytes)\n\
num   pkts bytes target     prot opt in     out     source               destination\n\
1        3   180 DNAT       tcp  --  eth0   *       103.236.56.202       122.9.62.176         tcp dpt:51001 to:172.29.10.246:2307\n\
2        0     0 DNAT       tcp  --  *      *       103.236.56.210/32    122.9.62.176/32      tcp dpt:51002 to:172.29.10.247:2308\n\
3        1    60 RETURN     all  --  *      *       198.51.100.0/24      0.0.0.0/0\n\
4        0     0 LOG        all  --  *      *       0.0.0.0/0            0.0.0.0/0            LOG flags 0 level 4 prefix \"fg\"\n\
                                                                           limit: avg 5/min burst 5\n\
\n\
Chain POSTROUTING (policy ACCEPT 5 packets, 300 bytes)\n\
num   pkts bytes target     prot opt in     out     source               destination\n\
1        2   120 SNAT       tcp  --  *      eth0    103.236.56.202/32    172.29.10.246/32     tcp dpt:2307 to:192.168.252.114\n\
2        0     0            all  --  *      *       192.0.2.0/24         0.0.0.0/0\n\
\n\
Chain DOCKER (0 references)\n";

    #[test]
    fn listing_parses_counters_targets_interfaces_and_options() {
        let listing = parse_listing(LISTING);
        assert_eq!(listing.chains, vec!["PREROUTING", "POSTROUTING", "DOCKER"]);
        assert_eq!(listing.rows.len(), 6);
        let first = &listing.rows[0];
        assert_eq!((first.chain.as_str(), first.number), ("PREROUTING", 1));
        assert_eq!((first.stat.pkts.as_str(), first.stat.bytes.as_str()), ("3", "180"));
        assert_eq!(first.stat.target, "DNAT");
        assert_eq!(first.stat.proto, "tcp");
        assert_eq!(first.stat.opt, "--");
        assert_eq!((first.stat.input.as_str(), first.stat.output.as_str()), ("eth0", "*"));
        assert_eq!(first.stat.source, "103.236.56.202");
        assert_eq!(first.stat.destination, "122.9.62.176");
        assert_eq!(first.stat.options, "tcp dpt:51001 to:172.29.10.246:2307");
        // Wrapped option lists are joined onto the rule they belong to.
        let log = listing.stat("PREROUTING", 4).unwrap();
        assert!(log.options.contains("LOG flags 0 level 4 prefix \"fg\""), "{}", log.options);
        assert!(log.options.contains("limit: avg 5/min burst 5"), "{}", log.options);
        let snat = listing.stat("POSTROUTING", 1).unwrap();
        assert_eq!(snat.target, "SNAT");
        assert_eq!(snat.output, "eth0");
        assert_eq!(snat.options, "tcp dpt:2307 to:192.168.252.114");
        // A rule without `-j` keeps its source/destination columns intact.
        let no_target = listing.stat("POSTROUTING", 2).unwrap();
        assert_eq!(no_target.target, "");
        assert_eq!(no_target.proto, "all");
        assert_eq!(no_target.source, "192.0.2.0/24");
        assert_eq!(no_target.destination, "0.0.0.0/0");
        // Chains without rules still appear.
        assert!(listing.chains.contains(&"DOCKER".to_string()));
        // Unknown line noise (e.g. a sudo prompt) is ignored, not misparsed.
        let noisy = format!("[sudo] password for ops: \r\n{LISTING}");
        assert_eq!(parse_listing(&noisy).rows.len(), listing.rows.len());
        assert!(parse_listing("sudo: a password is required").rows.is_empty());
    }

    #[test]
    fn export_commands_replay_policies_chains_and_rules() {
        let dump = "-P PREROUTING ACCEPT\n\
-P POSTROUTING ACCEPT\n\
-N DOCKER\n\
-A PREROUTING -s 103.236.56.202/32 -d 122.9.62.176/32 -p tcp -m tcp --dport 51001 -j DNAT --to-destination 172.29.10.246:2307\n\
-A PREROUTING -s 192.0.2.10 -m comment --comment \"LAN 'network' $HOME\" -j RETURN\n\
-A POSTROUTING -s 103.236.56.202/32 -d 172.29.10.246/32 -p tcp -m tcp --dport 2307 -j SNAT --to-source 192.168.252.114\n\
-A DOCKER -i docker0 -j RETURN\n";
        let commands = export_commands("nat", dump);
        assert_eq!(commands.len(), 7);
        assert_eq!(commands[0], "sudo iptables -t nat -P PREROUTING ACCEPT");
        assert_eq!(commands[1], "sudo iptables -t nat -P POSTROUTING ACCEPT");
        assert_eq!(commands[2], "sudo iptables -t nat -N DOCKER");
        assert_eq!(
            commands[3],
            "sudo iptables -t nat -A PREROUTING -s 103.236.56.202/32 -d 122.9.62.176/32 -p tcp -m tcp --dport 51001 -j DNAT --to-destination 172.29.10.246:2307"
        );
        // Arguments with quotes are re-quoted so the exported line is safe to type in a shell.
        let words = shell_words::split(&commands[4]).unwrap();
        assert_eq!(&words[..6], ["sudo", "iptables", "-t", "nat", "-A", "PREROUTING"]);
        assert!(words.contains(&"LAN 'network' $HOME".to_string()), "{words:?}");
        assert_eq!(words.last().unwrap(), "RETURN");
        assert!(commands[5].starts_with("sudo iptables -t nat -A POSTROUTING "));
        assert!(commands[6].starts_with("sudo iptables -t nat -A DOCKER "));
        // Custom chains are created before rules reference them, and only direct commands are emitted.
        let position = |needle: &str| commands.iter().position(|c| c.contains(needle)).unwrap();
        assert!(position("-N DOCKER") < position("-A DOCKER"));
        for command in &commands {
            assert!(command.starts_with("sudo iptables -t nat "));
            for forbidden in ["sudo -n", "/bin/sh", "<<", "sha256sum", "stty"] {
                assert!(!command.contains(forbidden), "{forbidden} in {command}");
            }
        }
        assert!(export_commands("nat", "sudo: a password is required").is_empty());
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

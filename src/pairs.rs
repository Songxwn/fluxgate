//! Paired NAT rule detection and form model.
//!
//! A very common source-specific port-forward is two rules that must be managed together:
//!
//! ```text
//! iptables -t nat -A PREROUTING  -s SRC -d VIP        -p tcp --dport EXT  -j DNAT --to-destination INTERNAL:INT
//! iptables -t nat -A POSTROUTING -s SRC -d INTERNAL   -p tcp --dport INT  -j SNAT --to-source SNAT_IP
//! ```
//!
//! [`find_pairs`] groups loaded rules that have exactly this shape and [`build_pair`]
//! creates both rules from one form. Complex rules with extension matches remain
//! individual rows so editing a pair can never silently drop extra options.
use crate::rules::Rule;
use std::net::Ipv4Addr;

fn norm_host(value: &str) -> &str {
    value.strip_suffix("/32").unwrap_or(value)
}

fn trim(value: &str) -> String {
    value.trim().to_owned()
}

pub fn is_single_port(value: &str) -> bool {
    !value.is_empty()
        && value.chars().all(|c| c.is_ascii_digit())
        && value.parse::<u16>().map(|port| port > 0).unwrap_or(false)
}

/// If `rule` is a simple PREROUTING DNAT rule, returns `(internal_host, internal_port)`.
fn simple_dnat(rule: &Rule) -> Option<(String, String)> {
    if rule.chain != "PREROUTING"
        || rule.target != "DNAT"
        || rule.advanced
        || !matches!(rule.proto.as_str(), "tcp" | "udp")
        || rule.src.is_empty()
        || rule.dst.is_empty()
        || !rule.sport.is_empty()
        || !rule.output.is_empty()
        || !is_single_port(&rule.dport)
    {
        return None;
    }
    let (host, port) = rule.to.split_once(':')?;
    if host.is_empty() || !is_single_port(port) {
        return None;
    }
    Some((host.to_owned(), port.to_owned()))
}

fn simple_snat_matches(snat: &Rule, dnat: &Rule, internal_host: &str, internal_port: &str) -> bool {
    snat.chain == "POSTROUTING"
        && snat.target == "SNAT"
        && !snat.advanced
        && snat.proto == dnat.proto
        && norm_host(&snat.src) == norm_host(&dnat.src)
        && norm_host(&snat.dst) == norm_host(internal_host)
        && snat.dport == internal_port
        && !snat.to.is_empty()
        && snat.sport.is_empty()
        && snat.input.is_empty()
        // A shared comment lets the pair editor round-trip without changing either rule.
        && snat.comment == dnat.comment
}

/// Finds DNAT → SNAT pairs among loaded rules. Returns `(dnat_index, snat_index)` pairs in
/// DNAT order; each SNAT rule is used at most once.
pub fn find_pairs(rows: &[Rule]) -> Vec<(usize, usize)> {
    let mut used = vec![false; rows.len()];
    let mut pairs = Vec::new();
    for (dnat_index, dnat) in rows.iter().enumerate() {
        let Some((host, port)) = simple_dnat(dnat) else {
            continue;
        };
        let candidate = (0..rows.len()).find(|&snat_index| {
            !used[snat_index] && simple_snat_matches(&rows[snat_index], dnat, &host, &port)
        });
        if let Some(snat_index) = candidate {
            used[snat_index] = true;
            pairs.push((dnat_index, snat_index));
        }
    }
    pairs
}

/// One form for both rules of a pair.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PairForm {
    pub src: String,
    pub vip: String,
    pub proto: String,
    pub ext_port: String,
    pub internal_ip: String,
    pub int_port: String,
    pub snat_to: String,
    pub in_iface: String,
    pub out_iface: String,
    pub comment: String,
}

impl Default for PairForm {
    fn default() -> Self {
        Self {
            src: String::new(),
            vip: String::new(),
            proto: "tcp".into(),
            ext_port: String::new(),
            internal_ip: String::new(),
            int_port: String::new(),
            snat_to: String::new(),
            in_iface: String::new(),
            out_iface: String::new(),
            comment: String::new(),
        }
    }
}

impl PairForm {
    pub fn from_rules(dnat: &Rule, snat: &Rule) -> Self {
        let (host, port) = dnat
            .to
            .split_once(':')
            .map(|(host, port)| (host.to_owned(), port.to_owned()))
            .unwrap_or_else(|| (dnat.to.clone(), dnat.dport.clone()));
        Self {
            src: dnat.src.clone(),
            vip: dnat.dst.clone(),
            proto: if dnat.proto.is_empty() {
                "tcp".into()
            } else {
                dnat.proto.clone()
            },
            ext_port: dnat.dport.clone(),
            internal_ip: norm_host(&host).to_owned(),
            int_port: port,
            snat_to: snat.to.clone(),
            in_iface: dnat.input.clone(),
            out_iface: snat.output.clone(),
            comment: if dnat.comment.is_empty() {
                snat.comment.clone()
            } else {
                dnat.comment.clone()
            },
        }
    }
}

/// Validates the pair form and produces the DNAT rule followed by its SNAT rule.
pub fn build_pair(form: &PairForm) -> Result<(Rule, Rule), String> {
    let proto = trim(&form.proto);
    if !matches!(proto.as_str(), "tcp" | "udp") {
        return Err("成对规则协议需为 tcp 或 udp".into());
    }
    let src = trim(&form.src);
    let vip = trim(&form.vip);
    let ext_port = trim(&form.ext_port);
    let internal_ip = trim(&form.internal_ip);
    let int_port = trim(&form.int_port);
    let snat_to = trim(&form.snat_to);
    if src.is_empty()
        || vip.is_empty()
        || ext_port.is_empty()
        || internal_ip.is_empty()
        || int_port.is_empty()
        || snat_to.is_empty()
    {
        return Err(
            "请填写完整的成对规则：源 IP、外部目的 IP、外部端口、内部主机、内部端口和 SNAT 源地址"
                .into(),
        );
    }
    if !is_single_port(&ext_port) || !is_single_port(&int_port) {
        return Err("外部端口和内部端口需为 1–65535 的单个端口".into());
    }
    if internal_ip.parse::<Ipv4Addr>().is_err() {
        return Err("内部主机需为单个 IPv4 地址".into());
    }
    let comment = trim(&form.comment);
    let in_iface = trim(&form.in_iface);
    let out_iface = trim(&form.out_iface);

    let mut dnat = Rule::new("DNAT");
    dnat.chain = "PREROUTING".into();
    dnat.proto = proto.clone();
    dnat.src = src.clone();
    dnat.dst = vip;
    dnat.dport = ext_port;
    dnat.to = format!("{internal_ip}:{int_port}");
    dnat.input = in_iface;
    dnat.comment = comment.clone();

    let mut snat = Rule::new("SNAT");
    snat.chain = "POSTROUTING".into();
    snat.proto = proto;
    snat.src = src;
    // Keep the /32 form that `iptables -S` prints so an unchanged pair is a true no-op.
    snat.dst = format!("{internal_ip}/32");
    snat.dport = int_port;
    snat.to = snat_to;
    snat.output = out_iface;
    snat.comment = comment;

    // Reuse the full single-rule validator for IP/CIDR, interfaces, comments and ports.
    dnat.action("nat", false)?;
    snat.action("nat", false)?;
    Ok((dnat, snat))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules;

    const SAMPLE: &str = "-P PREROUTING ACCEPT\n-P POSTROUTING ACCEPT\n\
-A PREROUTING -s 103.236.56.202/32 -d 122.9.62.176/32 -p tcp -m tcp --dport 51001 -j DNAT --to-destination 172.29.10.246:2307\n\
-A POSTROUTING -s 103.236.56.202/32 -d 172.29.10.246/32 -p tcp -m tcp --dport 2307 -j SNAT --to-source 192.168.252.114\n";

    fn example_rows() -> Vec<Rule> {
        rules::parse(SAMPLE).unwrap().1
    }

    #[test]
    fn detects_the_example_dnat_snat_pair() {
        let rows = example_rows();
        assert_eq!(find_pairs(&rows), vec![(0, 1)]);
    }

    #[test]
    fn mismatched_or_complex_rules_are_not_grouped() {
        let base = example_rows();
        // Wrong SNAT destination port breaks the pair.
        let mut wrong_port = base.clone();
        wrong_port[1].dport = "9999".into();
        assert!(find_pairs(&wrong_port).is_empty());
        // Wrong source breaks the pair.
        let mut wrong_src = base.clone();
        wrong_src[1].src = "103.236.56.203/32".into();
        assert!(find_pairs(&wrong_src).is_empty());
        // Extra extension matches keep rules as individual rows.
        let mut complex = base.clone();
        complex[0].advanced = true;
        assert!(find_pairs(&complex).is_empty());
        // A single DNAT rule has no pair.
        assert!(find_pairs(&base[..1]).is_empty());
        // A 0.0.0.0/0 source still pairs when both rules use it.
        let mut any_src = base.clone();
        any_src[0].src = "0.0.0.0/0".into();
        any_src[1].src = "0.0.0.0/0".into();
        assert_eq!(find_pairs(&any_src), vec![(0, 1)]);
        // Different comments keep the rules as individual rows instead of being overwritten.
        let mut comments = base.clone();
        comments[0].comment = "a".into();
        comments[1].comment = "b".into();
        assert!(find_pairs(&comments).is_empty());
        comments[1].comment = "a".into();
        assert_eq!(find_pairs(&comments), vec![(0, 1)]);
    }

    #[test]
    fn form_roundtrip_rebuilds_both_rules_from_the_example() {
        let rows = example_rows();
        let form = PairForm::from_rules(&rows[0], &rows[1]);
        assert_eq!(form.src, "103.236.56.202/32");
        assert_eq!(form.vip, "122.9.62.176/32");
        assert_eq!(form.ext_port, "51001");
        assert_eq!(form.internal_ip, "172.29.10.246");
        assert_eq!(form.int_port, "2307");
        assert_eq!(form.snat_to, "192.168.252.114");
        assert_eq!(form.proto, "tcp");
        let (dnat, snat) = build_pair(&form).unwrap();
        assert!(!dnat.advanced && !snat.advanced);
        let d = dnat.action("nat", false).unwrap();
        assert_eq!(
            d,
            "iptables -t nat -A PREROUTING -p tcp -s 103.236.56.202/32 -d 122.9.62.176/32 --dport 51001 -j DNAT --to-destination 172.29.10.246:2307"
        );
        let s = snat.action("nat", false).unwrap();
        assert_eq!(
            s,
            "iptables -t nat -A POSTROUTING -p tcp -s 103.236.56.202/32 -d 172.29.10.246/32 --dport 2307 -j SNAT --to-source 192.168.252.114"
        );
        // Built rules are detected as a pair again (fresh rules carry no /32 on DNAT dst/src).
        let rebuilt = vec![dnat, snat];
        assert_eq!(find_pairs(&rebuilt), vec![(0, 1)]);
    }

    #[test]
    fn form_validates_required_fields_ports_and_internal_host() {
        let valid = PairForm {
            src: "103.236.56.202".into(),
            vip: "122.9.62.176".into(),
            proto: "tcp".into(),
            ext_port: "51001".into(),
            internal_ip: "172.29.10.246".into(),
            int_port: "2307".into(),
            snat_to: "192.168.252.114".into(),
            ..Default::default()
        };
        let (dnat, snat) = build_pair(&valid).unwrap();
        assert!(dnat.rendered_spec().contains("--to-destination 172.29.10.246:2307"));
        assert!(snat.rendered_spec().contains("-d 172.29.10.246/32"));
        assert!(snat.rendered_spec().contains("--to-source 192.168.252.114"));

        for (change, needle) in [
            (
                PairForm {
                    src: " ".into(),
                    ..valid.clone()
                },
                "请填写完整",
            ),
            (
                PairForm {
                    ext_port: "51001:51010".into(),
                    ..valid.clone()
                },
                "单个端口",
            ),
            (
                PairForm {
                    int_port: "70000".into(),
                    ..valid.clone()
                },
                "单个端口",
            ),
            (
                PairForm {
                    internal_ip: "172.29.10.0/24".into(),
                    ..valid.clone()
                },
                "单个 IPv4",
            ),
            (
                PairForm {
                    proto: "icmp".into(),
                    ..valid.clone()
                },
                "tcp 或 udp",
            ),
            (
                PairForm {
                    vip: "not-an-ip".into(),
                    ..valid.clone()
                },
                "IPv4 地址无效",
            ),
            (
                PairForm {
                    snat_to: "bad".into(),
                    ..valid.clone()
                },
                "IPv4 地址无效",
            ),
        ] {
            let error = build_pair(&change).unwrap_err();
            assert!(error.contains(needle), "unexpected error: {error}");
        }
        // UDP pairs work too, and optional interfaces/comments appear on the right rule.
        let udp = PairForm {
            proto: "udp".into(),
            ext_port: "51820".into(),
            int_port: "51820".into(),
            in_iface: "eth1".into(),
            out_iface: "eth0".into(),
            comment: "lab 'udp' pair".into(),
            ..valid
        };
        let (dnat, snat) = build_pair(&udp).unwrap();
        assert!(dnat.input == "eth1" && dnat.output.is_empty());
        assert!(snat.output == "eth0" && snat.input.is_empty());
        let comment = "lab 'udp' pair".to_string();
        assert!(shell_words::split(&dnat.rendered_spec())
            .unwrap()
            .contains(&comment));
        assert!(shell_words::split(&snat.rendered_spec())
            .unwrap()
            .contains(&comment));
    }
}

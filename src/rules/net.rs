//! Network exposure analysis shared by the security-group and RDS rules.
//!
//! "Port 22 is open to the world" has several shapes:
//! - a direct `0.0.0.0/0` / `::/0` rule,
//! - a *broad* CIDR that is not literally world but close (`0.0.0.0/1` is half the internet),
//! - several CIDRs that together cover everything (`0.0.0.0/1` + `128.0.0.0/1`),
//! - a managed prefix list reference whose entries include any of the above.

use std::net::{Ipv4Addr, Ipv6Addr};

use ipnet::{IpNet, Ipv4Net, Ipv6Net};

use crate::model::IngressRule;

/// Ports that should never be reachable from the internet.
pub const ADMIN_PORTS: &[(u16, &str)] = &[
    (22, "SSH"),
    (23, "Telnet"),
    (3389, "RDP"),
    (5985, "WinRM"),
    (5986, "WinRM-HTTPS"),
    (3306, "MySQL"),
    (5432, "PostgreSQL"),
    (1433, "MSSQL"),
    (1521, "Oracle"),
    (5439, "Redshift"),
    (27017, "MongoDB"),
    (6379, "Redis"),
    (11211, "Memcached"),
    (9200, "Elasticsearch"),
    (2379, "etcd"),
];

/// Largest IPv4 prefix length still considered "broad" (a /8 is 16.7M addresses).
const BROAD_V4_MAX_PREFIX: u8 = 8;
/// Largest IPv6 prefix length still considered "broad".
const BROAD_V6_MAX_PREFIX: u8 = 16;

#[derive(Debug, Clone, PartialEq)]
pub enum CidrClass {
    World,
    Broad { percent_of_space: f64 },
    Scoped,
}

fn private_v4() -> [Ipv4Net; 5] {
    [
        Ipv4Net::new(Ipv4Addr::new(10, 0, 0, 0), 8).expect("valid"),
        Ipv4Net::new(Ipv4Addr::new(172, 16, 0, 0), 12).expect("valid"),
        Ipv4Net::new(Ipv4Addr::new(192, 168, 0, 0), 16).expect("valid"),
        Ipv4Net::new(Ipv4Addr::new(100, 64, 0, 0), 10).expect("valid"),
        Ipv4Net::new(Ipv4Addr::new(127, 0, 0, 0), 8).expect("valid"),
    ]
}

pub fn classify(cidr: &str) -> CidrClass {
    let Ok(net) = cidr.trim().parse::<IpNet>() else {
        return CidrClass::Scoped;
    };
    match net {
        IpNet::V4(n) if n.prefix_len() == 0 => CidrClass::World,
        IpNet::V6(n) if n.prefix_len() == 0 => CidrClass::World,
        IpNet::V4(n) => {
            let private = private_v4().iter().any(|p| p.contains(&n));
            if n.prefix_len() <= BROAD_V4_MAX_PREFIX && !private {
                CidrClass::Broad {
                    percent_of_space: 100.0 / 2f64.powi(i32::from(n.prefix_len())),
                }
            } else {
                CidrClass::Scoped
            }
        }
        IpNet::V6(n) => {
            let ula = Ipv6Net::new(Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 0), 7).expect("valid");
            if n.prefix_len() <= BROAD_V6_MAX_PREFIX && !ula.contains(&n) {
                CidrClass::Broad {
                    percent_of_space: 100.0 / 2f64.powi(i32::from(n.prefix_len())),
                }
            } else {
                CidrClass::Scoped
            }
        }
    }
}

/// Do these CIDRs, merged, cover the whole IPv4 or IPv6 space?
pub fn union_covers_world(cidrs: &[String]) -> bool {
    let nets: Vec<IpNet> = cidrs.iter().filter_map(|c| c.trim().parse().ok()).collect();
    let v4: Vec<Ipv4Net> = nets
        .iter()
        .filter_map(|n| match n {
            IpNet::V4(n) => Some(*n),
            _ => None,
        })
        .collect();
    let v6: Vec<Ipv6Net> = nets
        .iter()
        .filter_map(|n| match n {
            IpNet::V6(n) => Some(*n),
            _ => None,
        })
        .collect();
    Ipv4Net::aggregate(&v4).iter().any(|n| n.prefix_len() == 0)
        || Ipv6Net::aggregate(&v6).iter().any(|n| n.prefix_len() == 0)
}

/// One way an ingress rule is reachable from the internet.
#[derive(Debug, Clone, PartialEq)]
pub struct Exposure {
    /// `sg-world-cidr`, `sg-broad-cidr` or `sg-world-prefix-list`.
    pub cause: &'static str,
    /// Human-readable path, e.g. `pl-0a1b2c3d entry 0.0.0.0/0`.
    pub path: String,
}

pub fn exposures(rule: &IngressRule) -> Vec<Exposure> {
    let mut out = Vec::new();
    let mut any_world = false;
    for cidr in &rule.cidrs {
        match classify(cidr) {
            CidrClass::World => {
                any_world = true;
                out.push(Exposure {
                    cause: "sg-world-cidr",
                    path: format!("direct CIDR {cidr}"),
                });
            }
            CidrClass::Broad { percent_of_space } => out.push(Exposure {
                cause: "sg-broad-cidr",
                path: format!("broad CIDR {cidr} ({percent_of_space:.1}% of the address space)"),
            }),
            CidrClass::Scoped => {}
        }
    }
    if !any_world && rule.cidrs.len() > 1 && union_covers_world(&rule.cidrs) {
        out.retain(|e| e.cause != "sg-broad-cidr");
        out.push(Exposure {
            cause: "sg-broad-cidr",
            path: format!(
                "CIDRs {} together cover the entire address space",
                rule.cidrs.join(" + ")
            ),
        });
    }
    for pl in &rule.prefix_lists {
        let Some(entries) = &pl.entries else { continue };
        let open: Vec<&String> = entries
            .iter()
            .filter(|e| classify(e) != CidrClass::Scoped)
            .collect();
        if !open.is_empty() || union_covers_world(entries) {
            let shown = if open.is_empty() {
                entries
                    .iter()
                    .map(String::as_str)
                    .collect::<Vec<_>>()
                    .join(" + ")
            } else {
                open.iter()
                    .map(|s| s.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            };
            out.push(Exposure {
                cause: "sg-world-prefix-list",
                path: format!("managed prefix list {} containing {shown}", pl.id),
            });
        }
    }
    out
}

/// Admin ports admitted by `rule`.
pub fn admin_ports(rule: &IngressRule) -> Vec<(u16, &'static str)> {
    ADMIN_PORTS
        .iter()
        .copied()
        .filter(|(p, _)| rule.covers_port(*p))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::PrefixListRef;

    fn rule(cidrs: &[&str]) -> IngressRule {
        IngressRule {
            protocol: "tcp".into(),
            from_port: Some(22),
            to_port: Some(22),
            cidrs: cidrs.iter().map(|s| s.to_string()).collect(),
            ..Default::default()
        }
    }

    #[test]
    fn classifies_cidrs() {
        assert_eq!(classify("0.0.0.0/0"), CidrClass::World);
        assert_eq!(classify("::/0"), CidrClass::World);
        assert!(
            matches!(classify("0.0.0.0/1"), CidrClass::Broad { percent_of_space } if (percent_of_space - 50.0).abs() < 1e-9)
        );
        assert!(matches!(classify("2000::/3"), CidrClass::Broad { .. }));
        assert_eq!(classify("10.0.0.0/8"), CidrClass::Scoped);
        assert_eq!(classify("203.0.113.0/24"), CidrClass::Scoped);
        assert_eq!(classify("fd00::/8"), CidrClass::Scoped);
    }

    #[test]
    fn split_cidrs_cover_world() {
        let e = exposures(&rule(&["0.0.0.0/1", "128.0.0.0/1"]));
        assert_eq!(e.len(), 1);
        assert_eq!(e[0].cause, "sg-broad-cidr");
        assert!(e[0].path.contains("together cover"));
    }

    #[test]
    fn prefix_list_with_world_entry() {
        let mut r = rule(&[]);
        r.prefix_lists.push(PrefixListRef {
            id: "pl-0123".into(),
            entries: Some(vec!["198.51.100.0/24".into(), "0.0.0.0/0".into()]),
        });
        r.prefix_lists.push(PrefixListRef {
            id: "pl-unresolved".into(),
            entries: None,
        });
        let e = exposures(&r);
        assert_eq!(e.len(), 1);
        assert_eq!(e[0].cause, "sg-world-prefix-list");
        assert!(e[0].path.contains("pl-0123"));
    }

    #[test]
    fn port_coverage() {
        let mut r = rule(&["0.0.0.0/0"]);
        assert_eq!(admin_ports(&r), vec![(22, "SSH")]);
        r.protocol = "-1".into();
        assert_eq!(admin_ports(&r).len(), ADMIN_PORTS.len());
        r.protocol = "icmp".into();
        assert!(admin_ports(&r).is_empty());
    }
}

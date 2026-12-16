//! Security group, RDS and EKS network exposure rules.

use crate::engine::{Domain, Outcome, RuleMeta, Severity, Violation};
use crate::model::*;
use crate::rules::BuiltinRule;
use crate::rules::net::{self, CidrClass};

pub fn rules() -> Vec<BuiltinRule> {
    vec![
        BuiltinRule::new(
            RuleMeta::builtin(
                "aws-ec2-admin-port-open",
                "Security group exposes an administrative or database port to the internet",
                Severity::High,
                Domain::Aws,
            )
            .rationale(
                "SSH, RDP and database ports reachable from the internet are scanned within minutes \
                 of exposure and are a leading initial-access vector. Exposure can come from a direct \
                 0.0.0.0/0 or ::/0 rule, from a broad CIDR such as 0.0.0.0/1, from several CIDRs that \
                 together cover the internet, or from a managed prefix list that contains them.",
            )
            .remediation(
                "Remove the internet-facing rule. Use SSM Session Manager or EC2 Instance Connect \
                 Endpoint instead of SSH/RDP, and restrict database access to application security \
                 groups. If a prefix list is the cause, fix the prefix list entries (they may be shared \
                 with other groups).",
            )
            .terraform_fix(
                r#"
                resource "aws_vpc_security_group_ingress_rule" "db_from_app" {
                  security_group_id            = aws_security_group.db.id
                  referenced_security_group_id = aws_security_group.app.id
                  ip_protocol                  = "tcp"
                  from_port                    = 5432
                  to_port                      = 5432
                }
                "#,
            )
            .reference("https://docs.aws.amazon.com/systems-manager/latest/userguide/session-manager.html"),
            check_admin_ports,
        ),
        BuiltinRule::new(
            RuleMeta::builtin(
                "aws-ec2-app-port-open",
                "Security group exposes an application port directly to the internet",
                Severity::Medium,
                Domain::Aws,
            )
            .rationale(
                "Web traffic should enter through a load balancer or CloudFront on 80/443. A service \
                 port such as 3000 or 8080 that also admits the internet lets clients skip that entry \
                 point together with its WAF, TLS, authentication and access logs. This is common on \
                 ECS services that run with a public IP.",
            )
            .remediation(
                "Allow the port only from the load balancer's security group and run the tasks or \
                 instances in private subnets. Waive the finding if the port is a deliberate public \
                 entry point (an NLB listener, a game server, a VPN).",
            )
            .terraform_fix(
                r#"
                resource "aws_vpc_security_group_ingress_rule" "app_from_alb" {
                  security_group_id            = aws_security_group.app.id
                  referenced_security_group_id = aws_security_group.alb.id
                  ip_protocol                  = "tcp"
                  from_port                    = 8080
                  to_port                      = 8080
                }
                "#,
            ),
            check_app_ports,
        ),
        BuiltinRule::new(
            RuleMeta::builtin(
                "aws-rds-public",
                "RDS instance is publicly accessible",
                Severity::High,
                Domain::Aws,
            )
            .rationale(
                "publicly_accessible gives the instance a public DNS name and IP. Its security groups \
                 are then the only barrier between the database and the internet; when they also admit \
                 the internet the database is directly reachable.",
            )
            .remediation(
                "Set publicly_accessible = false, place the instance in private subnets, and reach it \
                 through the application tier, a bastion via SSM, or RDS Proxy.",
            )
            .terraform_fix(
                r#"
                resource "aws_db_instance" "this" {
                  # ...
                  publicly_accessible    = false
                  db_subnet_group_name   = aws_db_subnet_group.private.name
                  vpc_security_group_ids = [aws_security_group.db.id]
                }
                "#,
            ),
            check_rds_public,
        ),
        BuiltinRule::new(
            RuleMeta::builtin(
                "aws-eks-public-endpoint",
                "EKS API endpoint is public and not restricted by CIDR",
                Severity::High,
                Domain::Aws,
            )
            .rationale(
                "A public Kubernetes API endpoint open to 0.0.0.0/0 exposes the control plane to \
                 credential stuffing and to any future authentication vulnerability.",
            )
            .remediation(
                "Enable the private endpoint and either disable the public endpoint or restrict \
                 public_access_cidrs to known egress ranges (VPN, CI runners).",
            )
            .terraform_fix(
                r#"
                resource "aws_eks_cluster" "this" {
                  # ...
                  vpc_config {
                    subnet_ids              = var.private_subnet_ids
                    endpoint_private_access = true
                    endpoint_public_access  = true
                    public_access_cidrs     = ["203.0.113.0/24"] # office / VPN egress
                  }
                }
                "#,
            ),
            check_eks_endpoint,
        ),
    ]
}

fn check_admin_ports(inv: &Inventory, out: &mut Outcome) {
    for (r, sg) in inv.security_groups() {
        out.checked(r);
        for rule in &sg.ingress {
            let ports = net::admin_ports(rule);
            if ports.is_empty() {
                continue;
            }
            for exposure in net::exposures(rule) {
                let all_ports = rule.protocol == "-1" || rule.protocol.eq_ignore_ascii_case("all");
                let port_list = if all_ports {
                    "all ports (protocol -1)".to_string()
                } else {
                    ports
                        .iter()
                        .map(|(p, n)| format!("{n} {p}/{}", rule.protocol))
                        .collect::<Vec<_>>()
                        .join(", ")
                };
                let mut v = Violation::new(
                    r,
                    exposure.cause,
                    format!(
                        "Security group '{}' allows {port_list} from the internet via {}",
                        sg.name, exposure.path
                    ),
                )
                .evidence("exposure_path", exposure.path.clone())
                .evidence("ports", port_list)
                .evidence("rule_source", rule.source.clone());
                if all_ports {
                    v = v.severity(Severity::Critical);
                }
                if let Some(d) = &rule.description {
                    v = v.evidence("rule_description", d.clone());
                }
                out.report(v);
            }
        }
    }
}

/// World-open TCP ports other than 80/443. Rules that also open an admin port are left to
/// `aws-ec2-admin-port-open`, so one ingress rule gives one finding.
fn check_app_ports(inv: &Inventory, out: &mut Outcome) {
    for (r, sg) in inv.security_groups() {
        out.checked(r);
        for rule in &sg.ingress {
            let (Some(from), Some(to)) = (rule.from_port, rule.to_port) else {
                continue;
            };
            let tcp = rule.protocol.eq_ignore_ascii_case("tcp") || rule.protocol == "6";
            let web_only = from == to && matches!(from, 80 | 443);
            if !tcp || web_only || !net::admin_ports(rule).is_empty() {
                continue;
            }
            let ports = if from == to {
                from.to_string()
            } else {
                format!("{from}-{to}")
            };
            for exposure in net::exposures(rule) {
                let mut v = Violation::new(
                    r,
                    "sg-app-port-open",
                    format!(
                        "Security group '{}' allows application port {ports}/tcp from the internet via {}",
                        sg.name, exposure.path
                    ),
                )
                .evidence("exposure_path", exposure.path.clone())
                .evidence("ports", format!("{ports}/tcp"))
                .evidence("rule_source", rule.source.clone());
                if let Some(d) = &rule.description {
                    v = v.evidence("rule_description", d.clone());
                }
                out.report(v);
            }
        }
    }
}

fn check_rds_public(inv: &Inventory, out: &mut Outcome) {
    for (r, db) in inv.rds_instances() {
        let Some(public) = db.publicly_accessible else {
            continue;
        };
        out.checked(r);
        if !public {
            continue;
        }
        let port = db.port;
        let mut open_paths = Vec::new();
        let mut unresolved = Vec::new();
        for sg in &db.security_groups {
            match &sg.ingress {
                None => unresolved.push(sg.id.clone()),
                Some(rules) => {
                    for rule in rules {
                        let reaches = port.is_none_or(|p| rule.covers_port(p));
                        if reaches {
                            for e in net::exposures(rule) {
                                open_paths
                                    .push(format!("{} ({}) via {}", sg.id, rule.source, e.path));
                            }
                        }
                    }
                }
            }
        }
        let mut v = Violation::new(
            r,
            "rds-publicly-accessible",
            format!(
                "RDS {} '{}' has publicly_accessible = true{}",
                if db.is_cluster { "cluster" } else { "instance" },
                db.identifier,
                if open_paths.is_empty() {
                    ""
                } else {
                    " and its security groups admit the internet"
                }
            ),
        )
        .evidence(
            "engine",
            db.engine.clone().unwrap_or_else(|| "unknown".into()),
        )
        .evidence(
            "port",
            port.map(|p| p.to_string())
                .unwrap_or_else(|| "unknown".into()),
        );
        if open_paths.is_empty() {
            v = v.evidence(
                "reachability",
                if db.security_groups.is_empty() {
                    "no security groups in input; default VPC security group applies".to_string()
                } else if unresolved.len() == db.security_groups.len() {
                    format!("security groups not in input: {}", unresolved.join(", "))
                } else {
                    "attached security groups do not currently admit the internet; one rule change away from exposure".to_string()
                },
            );
        } else {
            v = v
                .severity(Severity::Critical)
                .evidence("reachable_from_internet", open_paths.join("; "));
        }
        out.report(v);
    }
}

fn check_eks_endpoint(inv: &Inventory, out: &mut Outcome) {
    for (r, c) in inv.eks_clusters() {
        out.checked(r);
        if c.endpoint_public_access != Some(true) {
            continue;
        }
        let cidrs = if c.public_access_cidrs.is_empty() {
            vec!["0.0.0.0/0".to_string()]
        } else {
            c.public_access_cidrs.clone()
        };
        let open: Vec<&String> = cidrs
            .iter()
            .filter(|c| net::classify(c) != CidrClass::Scoped)
            .collect();
        if open.is_empty() && !net::union_covers_world(&cidrs) {
            continue;
        }
        let mut v = Violation::new(
            r,
            "eks-public-endpoint-unrestricted",
            format!(
                "EKS cluster '{}' exposes its API server publicly to {}",
                c.name,
                cidrs.join(", ")
            ),
        )
        .evidence("public_access_cidrs", cidrs.join(", "));
        if c.public_access_cidrs.is_empty() {
            v = v.evidence(
                "note",
                "public_access_cidrs not set; AWS defaults to 0.0.0.0/0",
            );
        }
        if c.endpoint_private_access == Some(false) {
            v = v.evidence(
                "private_endpoint",
                "disabled: worker nodes also reach the API over the public endpoint",
            );
        }
        out.report(v);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules::testutil::*;

    fn sg(rules: Vec<IngressRule>) -> Spec {
        Spec::SecurityGroup(SecurityGroup {
            name: "web".into(),
            ingress: rules,
            ..Default::default()
        })
    }

    fn ssh(cidrs: &[&str]) -> IngressRule {
        IngressRule {
            protocol: "tcp".into(),
            from_port: Some(22),
            to_port: Some(22),
            cidrs: cidrs.iter().map(|s| s.to_string()).collect(),
            source: "r".into(),
            ..Default::default()
        }
    }

    #[test]
    fn three_paths_to_open_ssh() {
        let mut via_pl = ssh(&[]);
        via_pl.prefix_lists.push(PrefixListRef {
            id: "pl-1".into(),
            entries: Some(vec!["0.0.0.0/0".into()]),
        });
        let v = run(
            "aws-ec2-admin-port-open",
            vec![
                resource("direct", sg(vec![ssh(&["0.0.0.0/0"])])),
                resource("v6", sg(vec![ssh(&["::/0"])])),
                resource("broad", sg(vec![ssh(&["0.0.0.0/1", "128.0.0.0/1"])])),
                resource("pl", sg(vec![via_pl])),
                resource("ok", sg(vec![ssh(&["10.0.0.0/8"])])),
            ],
        );
        assert_eq!(
            causes(&v),
            [
                "sg-world-cidr",
                "sg-world-cidr",
                "sg-broad-cidr",
                "sg-world-prefix-list"
            ]
        );
    }

    #[test]
    fn https_from_world_is_fine() {
        let mut https = ssh(&["0.0.0.0/0"]);
        https.from_port = Some(443);
        https.to_port = Some(443);
        assert!(
            run(
                "aws-ec2-admin-port-open",
                vec![resource("w", sg(vec![https]))]
            )
            .is_empty()
        );
    }

    #[test]
    fn app_ports_open_to_the_world_bypass_the_load_balancer() {
        let port = |from: u16, to: u16, cidr: &str| {
            let mut r = ssh(&[cidr]);
            (r.from_port, r.to_port) = (Some(from), Some(to));
            sg(vec![r])
        };
        let v = run(
            "aws-ec2-app-port-open",
            vec![
                resource("ecs", port(3001, 3001, "0.0.0.0/0")),
                resource("range", port(8000, 8010, "::/0")),
                resource("https", port(443, 443, "0.0.0.0/0")),
                resource("internal", port(3001, 3001, "10.0.0.0/8")),
                // Reported by aws-ec2-admin-port-open instead.
                resource("ssh", port(22, 22, "0.0.0.0/0")),
            ],
        );
        let ids: Vec<_> = v.iter().map(|v| v.resource_id.as_str()).collect();
        assert_eq!(ids, ["ecs", "range"]);
    }

    #[test]
    fn rds_public_is_critical_when_sg_open() {
        let mut pg = ssh(&["0.0.0.0/0"]);
        pg.from_port = Some(5432);
        pg.to_port = Some(5432);
        let db = |sgs: Vec<SecurityGroupRef>| {
            Spec::RdsInstance(RdsInstance {
                identifier: "db".into(),
                port: Some(5432),
                publicly_accessible: Some(true),
                security_groups: sgs,
                ..Default::default()
            })
        };
        let v = run(
            "aws-rds-public",
            vec![
                resource(
                    "open",
                    db(vec![SecurityGroupRef {
                        id: "sg-1".into(),
                        ingress: Some(vec![pg]),
                    }]),
                ),
                resource(
                    "closed",
                    db(vec![SecurityGroupRef {
                        id: "sg-2".into(),
                        ingress: Some(vec![]),
                    }]),
                ),
            ],
        );
        assert_eq!(v[0].severity, Some(Severity::Critical));
        assert_eq!(v[1].severity, None);
        assert_eq!(
            causes(&v),
            ["rds-publicly-accessible", "rds-publicly-accessible"]
        );
    }

    #[test]
    fn eks_default_cidrs_are_world() {
        let c = |cidrs: Vec<String>| {
            Spec::EksCluster(EksCluster {
                name: "c".into(),
                endpoint_public_access: Some(true),
                endpoint_private_access: Some(true),
                public_access_cidrs: cidrs,
            })
        };
        let v = run(
            "aws-eks-public-endpoint",
            vec![
                resource("default", c(vec![])),
                resource("scoped", c(vec!["203.0.113.0/24".into()])),
            ],
        );
        assert_eq!(v.len(), 1);
        assert_eq!(v[0].resource_id, "default");
    }
}

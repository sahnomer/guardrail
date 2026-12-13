//! EC2 metadata service, EBS / RDS encryption and CloudTrail rules.

use crate::engine::{Domain, Outcome, RuleMeta, Severity, Violation};
use crate::model::*;
use crate::rules::BuiltinRule;

pub fn rules() -> Vec<BuiltinRule> {
    vec![
        BuiltinRule::new(
            RuleMeta::builtin(
                "aws-ec2-imdsv1",
                "EC2 instance allows IMDSv1",
                Severity::Medium,
                Domain::Aws,
            )
            .rationale(
                "IMDSv1 answers unauthenticated GET requests, so any SSRF bug in a workload can read \
                 the instance role's credentials (the 2019 Capital One breach). IMDSv2 requires a \
                 session token obtained with a PUT, which SSRF typically cannot do.",
            )
            .remediation("Require IMDSv2 (http_tokens = \"required\") on instances and launch templates; set a hop limit of 1 unless containers need 2.")
            .terraform_fix(
                r#"
                metadata_options {
                  http_endpoint               = "enabled"
                  http_tokens                 = "required"
                  http_put_response_hop_limit = 1
                }
                "#,
            ),
            check_imds,
        ),
        BuiltinRule::new(
            RuleMeta::builtin(
                "aws-ec2-user-data-secrets",
                "EC2 user data contains a plaintext credential",
                Severity::High,
                Domain::Aws,
            )
            .rationale(
                "User data is not a secret store: anyone who can reach the instance metadata service \
                 (any process on the host, or an SSRF bug when IMDSv1 is allowed) and anyone with \
                 ec2:DescribeInstanceAttribute can read it, and it is kept in launch template versions.",
            )
            .remediation(
                "Remove the credential from user data. Fetch it at boot from Secrets Manager or SSM \
                 Parameter Store (SecureString) using the instance role, and rotate the exposed value.",
            )
            .terraform_fix(
                r#"
                user_data = base64encode(<<-EOT
                  #!/bin/bash
                  DB_PASSWORD=$(aws secretsmanager get-secret-value --secret-id prod/db --query SecretString --output text)
                EOT
                )
                "#,
            ),
            check_user_data,
        ),
        BuiltinRule::new(
            RuleMeta::builtin(
                "aws-ebs-encryption",
                "EBS volume is not encrypted",
                Severity::Medium,
                Domain::Aws,
            )
            .rationale(
                "Unencrypted volumes and their snapshots expose data at rest, and unencrypted snapshots \
                 can be shared publicly. Enabling EBS encryption by default per region removes the \
                 need to remember it per volume.",
            )
            .remediation("Enable EBS encryption by default in every region and set encrypted = true on volumes and root block devices.")
            .terraform_fix(
                r#"
                resource "aws_ebs_encryption_by_default" "this" {
                  enabled = true
                }
                "#,
            ),
            check_ebs,
        ),
        BuiltinRule::new(
            RuleMeta::builtin(
                "aws-rds-encryption",
                "RDS storage is not encrypted",
                Severity::Medium,
                Domain::Aws,
            )
            .rationale(
                "RDS encryption at rest can only be enabled at creation time; an unencrypted instance \
                 has to be migrated through an encrypted snapshot copy later, so catching it before \
                 deploy is much cheaper than after.",
            )
            .remediation("Set storage_encrypted = true (and a customer-managed kms_key_id where required) before the instance is created.")
            .terraform_fix(
                r#"
                resource "aws_db_instance" "this" {
                  # ...
                  storage_encrypted = true
                  kms_key_id        = aws_kms_key.rds.arn
                }
                "#,
            ),
            check_rds_encryption,
        ),
        BuiltinRule::new(
            RuleMeta::builtin(
                "aws-cloudtrail-multi-region",
                "CloudTrail is not logging all regions",
                Severity::High,
                Domain::Aws,
            )
            .rationale(
                "Without a logging, multi-region trail, API activity in unused regions (a favourite \
                 place for attackers to run crypto-miners) goes unrecorded, and incident response has \
                 no audit trail.",
            )
            .remediation("Create one multi-region (or organization) trail with logging and log file validation enabled, delivering to a locked-down bucket.")
            .terraform_fix(
                r#"
                resource "aws_cloudtrail" "org" {
                  name                          = "org-trail"
                  s3_bucket_name                = aws_s3_bucket.trail.id
                  is_multi_region_trail         = true
                  include_global_service_events = true
                  enable_log_file_validation    = true
                  kms_key_id                    = aws_kms_key.trail.arn
                }
                "#,
            ),
            check_cloudtrail,
        ),
    ]
}

fn check_imds(inv: &Inventory, out: &mut Outcome) {
    for (r, i) in inv.ec2_instances() {
        out.checked(r);
        if i.http_endpoint.as_deref() == Some("disabled")
            || i.http_tokens.as_deref() == Some("required")
        {
            continue;
        }
        let what = if i.is_launch_template {
            "Launch template"
        } else {
            "Instance"
        };
        let v = match i.http_tokens.as_deref() {
            Some(tokens) => Violation::new(
                r,
                "ec2-imdsv1-enabled",
                format!("{what} '{}' explicitly allows IMDSv1 (http_tokens = \"{tokens}\")", r.name),
            )
            .evidence("http_tokens", tokens.to_string()),
            None => Violation::new(
                r,
                "ec2-imdsv1-not-enforced",
                format!("{what} '{}' does not require IMDSv2; metadata_options is not set", r.name),
            )
            .evidence(
                "http_tokens",
                "not set (defaults to \"optional\" unless the AMI or account default requires IMDSv2)",
            ),
        };
        out.report(v);
    }
}

/// Secret-looking content in user data: (what, redacted excerpt).
pub fn user_data_secrets(text: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for line in text.lines() {
        let l = line.trim();
        if l.starts_with('#') && !l.contains("PRIVATE KEY") {
            continue;
        }
        if l.contains("-----BEGIN") && l.contains("PRIVATE KEY") {
            out.push((
                "private key".to_string(),
                "-----BEGIN ... PRIVATE KEY----- (redacted)".to_string(),
            ));
            continue;
        }
        // AWS access key ids.
        let bytes: Vec<char> = l.chars().collect();
        let mut found_key = false;
        for i in 0..bytes.len().saturating_sub(19) {
            let w: String = bytes[i..i + 20].iter().collect();
            if (w.starts_with("AKIA") || w.starts_with("ASIA"))
                && w.chars()
                    .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit())
            {
                out.push((
                    "AWS access key id".to_string(),
                    format!("{}... (redacted)", &w[..4]),
                ));
                found_key = true;
                break;
            }
        }
        if found_key {
            continue;
        }
        // NAME=value / NAME: value assignments with a secret-looking name and a literal value.
        let Some((name, value)) = l.split_once(['=', ':']) else {
            continue;
        };
        let name_up = name
            .trim()
            .trim_start_matches("export ")
            .trim_matches(|c| c == '"' || c == '\'')
            .to_ascii_uppercase();
        let value = value.trim().trim_matches(|c| c == '"' || c == '\'');
        let secretish = [
            "PASSWORD",
            "PASSWD",
            "SECRET",
            "TOKEN",
            "API_KEY",
            "APIKEY",
            "PRIVATE_KEY",
            "ACCESS_KEY",
        ]
        .iter()
        .any(|h| name_up.contains(h));
        let literal = value.len() >= 8
            && !value.contains("$(")
            && !value.contains("${")
            && !value.starts_with('$')
            && !value.starts_with("arn:")
            && !value.starts_with("{{resolve:")
            && !value.contains(' ');
        if secretish && literal && !name_up.contains(' ') {
            out.push((
                format!("literal {}", name.trim().trim_start_matches("export ")),
                format!("<redacted, {} chars>", value.len()),
            ));
        }
    }
    out
}

fn check_user_data(inv: &Inventory, out: &mut Outcome) {
    for (r, i) in inv.ec2_instances() {
        let Some(ud) = &i.user_data else { continue };
        out.checked(r);
        let hits = user_data_secrets(&ud.value);
        if hits.is_empty() {
            continue;
        }
        let aws_key = hits.iter().any(|(w, _)| w.starts_with("AWS access key"));
        let mut v = Violation::new(
            r,
            "ec2-user-data-secret",
            format!(
                "User data of '{}' contains {}",
                r.name,
                hits.iter()
                    .map(|(w, _)| w.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        )
        .evidence("user_data_source", ud.source.clone());
        for (what, excerpt) in hits.iter().take(5) {
            v = v.evidence("secret", format!("{what}: {excerpt}"));
        }
        if aws_key {
            v = v.severity(Severity::Critical);
        }
        if i.http_tokens.as_deref() != Some("required")
            && i.http_endpoint.as_deref() != Some("disabled")
        {
            v = v.evidence(
                "imds",
                "IMDSv1 is allowed: an SSRF bug can read user data without a token",
            );
        }
        out.report(v);
    }
}

fn check_ebs(inv: &Inventory, out: &mut Outcome) {
    for (r, acct) in inv.accounts() {
        let Some(enabled) = acct.ebs_encryption_by_default else {
            continue;
        };
        out.checked(r);
        if !enabled {
            out.report(Violation::new(
                r,
                "ebs-default-encryption-disabled",
                "EBS encryption by default is disabled in this region; new volumes are unencrypted unless each one opts in",
            ));
        }
    }
    for (r, v) in inv.ebs_volumes() {
        out.checked(r);
        if v.encrypted == Some(true) || v.account_default_encryption == Some(true) {
            continue;
        }
        out.report(
            Violation::new(
                r,
                "ebs-volume-unencrypted",
                format!(
                    "EBS volume '{}' is not encrypted{}",
                    r.name,
                    if v.encrypted.is_none() {
                        " (encrypted not set)"
                    } else {
                        ""
                    }
                ),
            )
            .evidence(
                "account_default_encryption",
                match v.account_default_encryption {
                    Some(b) => b.to_string(),
                    None => "unknown".into(),
                },
            ),
        );
    }
    for (r, i) in inv.ec2_instances() {
        if i.root_volume_encrypted == Some(false) {
            out.checked(r);
            out.report(Violation::new(
                r,
                "ebs-root-volume-unencrypted",
                format!(
                    "Instance '{}' root block device sets encrypted = false",
                    r.name
                ),
            ));
        }
    }
}

fn check_rds_encryption(inv: &Inventory, out: &mut Outcome) {
    for (r, db) in inv.rds_instances() {
        let Some(encrypted) = db.storage_encrypted else {
            continue;
        };
        out.checked(r);
        if !encrypted {
            out.report(
                Violation::new(
                    r,
                    "rds-storage-unencrypted",
                    format!("RDS '{}' storage is not encrypted at rest", db.identifier),
                )
                .evidence("engine", db.engine.clone().unwrap_or_default()),
            );
        }
    }
}

fn check_cloudtrail(inv: &Inventory, out: &mut Outcome) {
    let trails: Vec<_> = inv.cloudtrails().collect();
    for (r, acct) in inv.accounts() {
        // Only live posture can prove the absence of a trail.
        let (Origin::AwsLive { .. }, Some(count)) = (&r.origin, acct.trail_count) else {
            continue;
        };
        out.checked(r);
        let good = trails.iter().any(|(tr, t)| {
            matches!(tr.origin, Origin::AwsLive { .. })
                && t.multi_region == Some(true)
                && t.logging != Some(false)
        });
        if count == 0 {
            out.report(Violation::new(
                r,
                "cloudtrail-no-trail",
                "No CloudTrail trail exists in this account/region",
            ));
        } else if !good {
            out.report(Violation::new(
                r,
                "cloudtrail-no-multi-region-trail",
                "No logging multi-region CloudTrail trail exists; activity in other regions is not recorded",
            ));
        }
    }
    for (r, t) in trails {
        out.checked(r);
        if t.logging == Some(false) {
            out.report(
                Violation::new(
                    r,
                    "cloudtrail-logging-disabled",
                    format!("Trail '{}' exists but logging is stopped", t.name),
                )
                .evidence("is_logging", "false"),
            );
        }
        if t.multi_region == Some(false) {
            out.report(
                Violation::new(
                    r,
                    "cloudtrail-single-region",
                    format!("Trail '{}' records only its home region", t.name),
                )
                .severity(Severity::Medium)
                .evidence("is_multi_region_trail", "false"),
            );
        }
        if t.log_file_validation == Some(false) {
            out.report(
                Violation::new(
                    r,
                    "cloudtrail-log-validation-disabled",
                    format!("Trail '{}' does not validate log file integrity", t.name),
                )
                .severity(Severity::Low),
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules::testutil::*;

    #[test]
    fn imds_variants() {
        let inst = |tokens: Option<&str>| {
            Spec::Ec2Instance(Ec2Instance {
                http_tokens: tokens.map(str::to_string),
                ..Default::default()
            })
        };
        let v = run(
            "aws-ec2-imdsv1",
            vec![
                resource("a", inst(Some("optional"))),
                resource("b", inst(None)),
                resource("c", inst(Some("required"))),
            ],
        );
        assert_eq!(
            causes(&v),
            ["ec2-imdsv1-enabled", "ec2-imdsv1-not-enforced"]
        );
    }

    #[test]
    fn user_data_secret_detection() {
        let hits = user_data_secrets(
            "#!/bin/bash\nexport DB_PASSWORD='hunter2hunter2'\nAPI_TOKEN=$(aws ssm get-parameter --name x)\naws configure set aws_access_key_id AKIAIOSFODNN7EXAMPLE\nLOG_LEVEL=debug\n",
        );
        let what: Vec<&str> = hits.iter().map(|(w, _)| w.as_str()).collect();
        assert_eq!(what, ["literal DB_PASSWORD", "AWS access key id"]);
        assert!(hits.iter().all(|(_, e)| !e.contains("hunter2")));
        let v = run(
            "aws-ec2-user-data-secrets",
            vec![resource(
                "lt",
                Spec::Ec2Instance(Ec2Instance {
                    user_data: Some(Sourced::new(
                        "PASSWORD=abcdefgh123".to_string(),
                        "lt.user_data",
                    )),
                    ..Default::default()
                }),
            )],
        );
        assert_eq!(causes(&v), ["ec2-user-data-secret"]);
    }

    #[test]
    fn ebs_default_encryption_covers_volumes() {
        let vol = |enc, default| {
            Spec::EbsVolume(EbsVolume {
                encrypted: enc,
                account_default_encryption: default,
                ..Default::default()
            })
        };
        let v = run(
            "aws-ebs-encryption",
            vec![
                resource("a", vol(Some(false), Some(true))),
                resource("b", vol(Some(false), Some(false))),
                resource("c", vol(None, None)),
            ],
        );
        assert_eq!(v.len(), 2);
    }

    #[test]
    fn cloudtrail_absence_only_from_live() {
        let acct = |n| {
            Spec::AwsAccount(AwsAccount {
                trail_count: Some(n),
                ..Default::default()
            })
        };
        let v = run(
            "aws-cloudtrail-multi-region",
            vec![resource("acct", acct(0))],
        );
        assert_eq!(causes(&v), ["cloudtrail-no-trail"]);
        let v = run(
            "aws-cloudtrail-multi-region",
            vec![tf_resource("acct", acct(0))],
        );
        assert!(v.is_empty());
    }
}

//! S3 rules.
//!
//! "The bucket is public" has several independent root causes, and the fix differs for each:
//! - a bucket policy granting `Principal: "*"` without a scoping condition,
//! - a bucket ACL granting `AllUsers` / `AuthenticatedUsers` (canned `public-read`, ...),
//! - object ACLs (`aws_s3_object` with `acl = "public-read"`),
//!
//! and each path is only effective when the relevant S3 Block Public Access setting is off at
//! *both* the bucket and the account level. The rule reports every effective path separately
//! and names the setting that failed to stop it.

use crate::engine::{Domain, Outcome, RuleMeta, Severity, Violation};
use crate::model::*;
use crate::rules::BuiltinRule;

pub fn rules() -> Vec<BuiltinRule> {
    vec![
        BuiltinRule::new(
            RuleMeta::builtin(
                "aws-s3-public-bucket",
                "S3 bucket is publicly accessible",
                Severity::High,
                Domain::Aws,
            )
            .rationale(
                "Public buckets are the most common cause of cloud data leaks. Access can be granted \
                 by a bucket policy, a bucket ACL or object ACLs, and is only stopped if S3 Block \
                 Public Access is enabled at the bucket or account level.",
            )
            .remediation(
                "Remove the public grant (policy statement or ACL) and enable all four Block Public \
                 Access settings. Serve public content through CloudFront with Origin Access Control \
                 instead of a public bucket.",
            )
            .terraform_fix(
                r#"
                resource "aws_s3_bucket_public_access_block" "this" {
                  bucket                  = aws_s3_bucket.this.id
                  block_public_acls       = true
                  ignore_public_acls      = true
                  block_public_policy     = true
                  restrict_public_buckets = true
                }

                resource "aws_s3_bucket_ownership_controls" "this" {
                  bucket = aws_s3_bucket.this.id
                  rule { object_ownership = "BucketOwnerEnforced" } # disables ACLs
                }
                "#,
            )
            .reference("https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-block-public-access.html"),
            check_public_bucket,
        ),
        BuiltinRule::new(
            RuleMeta::builtin(
                "aws-s3-public-access-block",
                "S3 Block Public Access is not fully enabled",
                Severity::Medium,
                Domain::Aws,
            )
            .rationale(
                "Block Public Access is the safety net that keeps a future policy or ACL mistake from \
                 exposing data. CIS requires it at the account level and on every bucket.",
            )
            .remediation(
                "Enable all four settings with aws_s3_account_public_access_block (account) and \
                 aws_s3_bucket_public_access_block (each bucket).",
            )
            .terraform_fix(
                r#"
                resource "aws_s3_account_public_access_block" "this" {
                  block_public_acls       = true
                  ignore_public_acls      = true
                  block_public_policy     = true
                  restrict_public_buckets = true
                }
                "#,
            ),
            check_public_access_block,
        ),
        BuiltinRule::new(
            RuleMeta::builtin(
                "aws-s3-encryption",
                "S3 bucket has no explicit default encryption",
                Severity::Low,
                Domain::Aws,
            )
            .rationale(
                "Since January 2023 S3 encrypts new objects with SSE-S3 by default, so data is not \
                 stored in plaintext. Without an explicit configuration, however, there is no \
                 customer-managed key, no key policy separation of duties and no CloudTrail record of \
                 key usage, which many data-classification policies require.",
            )
            .remediation("Configure default encryption explicitly, preferably SSE-KMS with a customer-managed key and bucket keys enabled.")
            .terraform_fix(
                r#"
                resource "aws_s3_bucket_server_side_encryption_configuration" "this" {
                  bucket = aws_s3_bucket.this.id
                  rule {
                    apply_server_side_encryption_by_default {
                      sse_algorithm     = "aws:kms"
                      kms_master_key_id = aws_kms_key.s3.arn
                    }
                    bucket_key_enabled = true
                  }
                }
                "#,
            ),
            check_encryption,
        ),
    ]
}

const PUBLIC_CANNED: &[&str] = &["public-read", "public-read-write", "authenticated-read"];

fn is_terraform(r: &Resource) -> bool {
    matches!(r.origin, Origin::Terraform { .. })
}

/// Describe where the effective Block Public Access settings come from.
fn pab_evidence(b: &S3Bucket) -> String {
    let fmt = |s: &Option<Sourced<PublicAccessBlock>>, level: &str| match s {
        Some(s) => format!("{level}: {} [{}]", s.value, s.source),
        None => format!("{level}: not configured"),
    };
    format!(
        "{}; {}",
        fmt(&b.public_access_block, "bucket"),
        fmt(&b.account_public_access_block, "account")
    )
}

/// Explain, per level, why Block Public Access did not stop an exposure path.
fn why_not_blocked(b: &S3Bucket, flags: &str) -> String {
    let level = |s: &Option<Sourced<PublicAccessBlock>>, name: &str| match s {
        None => format!("no {name}-level block configured"),
        Some(s) if s.value == PublicAccessBlock::default() => {
            format!("{name}-level block disabled [{}]", s.source)
        }
        Some(s) => format!("{name}-level {flags} off [{}]", s.source),
    };
    format!(
        "{}; {}",
        level(&b.public_access_block, "bucket"),
        level(&b.account_public_access_block, "account")
    )
}

fn grants_write(actions: &[&str]) -> bool {
    actions.iter().any(|a| {
        let a = a.to_ascii_lowercase();
        a == "*" || a == "s3:*" || a.starts_with("s3:put") || a.starts_with("s3:delete")
    })
}

fn check_public_bucket(inv: &Inventory, out: &mut Outcome) {
    for (r, b) in inv.s3_buckets() {
        out.checked(r);
        let eff = b.effective_public_access_block();
        let tf = is_terraform(r);

        // Path 1: bucket policy.
        if let Some(policy) = &b.policy {
            // RestrictPublicBuckets ignores public policies; BlockPublicPolicy makes
            // PutBucketPolicy fail, so a planned public policy never lands.
            let neutralised = eff.restrict_public_buckets || (tf && eff.block_public_policy);
            if !neutralised {
                for st in policy.value.statements().filter(|s| s.is_public_allow()) {
                    let actions: Vec<&str> = st.actions().collect();
                    let sev = if grants_write(&actions) {
                        Severity::Critical
                    } else {
                        Severity::High
                    };
                    out.report(
                        Violation::new(
                            r,
                            "s3-public-bucket-policy",
                            format!(
                                "Bucket '{}' is public through its bucket policy: statement {} allows Principal \"*\" with no scoping condition",
                                b.name,
                                st.sid.as_deref().map(|s| format!("'{s}'")).unwrap_or_else(|| "(no Sid)".into())
                            ),
                        )
                        .severity(sev)
                        .evidence("exposure_path", "bucket policy")
                        .evidence("policy_source", policy.source.clone())
                        .evidence("actions", actions.join(", "))
                        .evidence("public_access_block", pab_evidence(b))
                        .evidence("not_blocked_because", why_not_blocked(b, "RestrictPublicBuckets/BlockPublicPolicy")),
                    );
                }
            }
        }

        let acls_effective =
            !b.acls_disabled() && !eff.ignore_public_acls && !(tf && eff.block_public_acls);

        // Path 2: bucket ACL.
        if let (Some(acl), true) = (&b.acl, acls_effective) {
            let mut public: Vec<String> = Vec::new();
            let mut write = false;
            if let Some(c) = acl
                .value
                .canned
                .as_deref()
                .filter(|c| PUBLIC_CANNED.contains(c))
            {
                public.push(format!("canned ACL {c}"));
                write |= c == "public-read-write";
            }
            for g in &acl.value.grants {
                if let Some(uri) = g
                    .uri
                    .as_deref()
                    .filter(|u| *u == ALL_USERS_URI || *u == AUTHENTICATED_USERS_URI)
                {
                    let who = uri.rsplit('/').next().unwrap_or(uri);
                    public.push(format!("{} granted to {who}", g.permission));
                    write |= matches!(
                        g.permission.as_str(),
                        "WRITE" | "WRITE_ACP" | "FULL_CONTROL"
                    );
                }
            }
            if !public.is_empty() {
                out.report(
                    Violation::new(
                        r,
                        "s3-public-acl",
                        format!(
                            "Bucket '{}' is public through its ACL ({})",
                            b.name,
                            public.join(", ")
                        ),
                    )
                    .severity(if write {
                        Severity::Critical
                    } else {
                        Severity::High
                    })
                    .evidence("exposure_path", "bucket ACL")
                    .evidence("acl_source", acl.source.clone())
                    .evidence("grants", public.join("; "))
                    .evidence(
                        "object_ownership",
                        b.object_ownership
                            .clone()
                            .unwrap_or_else(|| "not set (ACLs enabled)".into()),
                    )
                    .evidence("public_access_block", pab_evidence(b))
                    .evidence(
                        "not_blocked_because",
                        why_not_blocked(b, "IgnorePublicAcls/BlockPublicAcls"),
                    ),
                );
            }
        }

        // Path 3: object ACLs.
        if !b.public_objects.is_empty() && acls_effective {
            let objects: Vec<String> = b
                .public_objects
                .iter()
                .map(|o| format!("{} [{}]", o.value, o.source))
                .collect();
            out.report(
                Violation::new(
                    r,
                    "s3-public-object-acl",
                    format!(
                        "Bucket '{}' serves {} public object(s) through object ACLs",
                        b.name,
                        objects.len()
                    ),
                )
                .evidence("exposure_path", "object ACL")
                .evidence("objects", objects.join("; "))
                .evidence("public_access_block", pab_evidence(b)),
            );
        }
    }
}

fn check_public_access_block(inv: &Inventory, out: &mut Outcome) {
    for (r, acct) in inv.accounts() {
        let Some(pab) = &acct.s3_public_access_block else {
            continue;
        };
        out.checked(r);
        if !pab.value.is_fully_enabled() {
            out.report(
                Violation::new(
                    r,
                    "s3-account-pab-disabled",
                    "Account-level S3 Block Public Access is not fully enabled; every bucket without its own block can be made public",
                )
                .evidence("account_settings", pab.value.to_string())
                .evidence("source", pab.source.clone()),
            );
        }
    }
    for (r, b) in inv.s3_buckets() {
        out.checked(r);
        let eff = b.effective_public_access_block();
        if eff.is_fully_enabled() {
            continue;
        }
        let off: Vec<&str> = [
            ("BlockPublicAcls", eff.block_public_acls),
            ("IgnorePublicAcls", eff.ignore_public_acls),
            ("BlockPublicPolicy", eff.block_public_policy),
            ("RestrictPublicBuckets", eff.restrict_public_buckets),
        ]
        .into_iter()
        .filter(|(_, on)| !on)
        .map(|(n, _)| n)
        .collect();
        let cause = match (&b.public_access_block, &b.account_public_access_block) {
            (None, None) => "s3-pab-not-configured",
            (None, Some(_)) => "s3-pab-missing-account-disabled",
            (Some(b), _) if b.value == PublicAccessBlock::default() => "s3-pab-disabled",
            (Some(_), _) => "s3-pab-partially-disabled",
        };
        let mut v = Violation::new(
            r,
            cause,
            format!(
                "Bucket '{}' is not protected by Block Public Access ({} off)",
                b.name,
                off.join(", ")
            ),
        )
        .evidence("effective_settings_off", off.join(", "))
        .evidence("public_access_block", pab_evidence(b));
        if b.account_public_access_block.is_none() && is_terraform(r) {
            v = v.evidence(
                "note",
                "account-level block is not managed in this plan; it may still be enabled in the account",
            );
        }
        if !b.acls_disabled() && !eff.ignore_public_acls {
            v = v.evidence(
                "latent_path",
                "ACLs are enabled and not ignored: any principal with s3:PutObjectAcl can make objects public",
            );
        }
        out.report(v);
    }
}

fn check_encryption(inv: &Inventory, out: &mut Outcome) {
    for (r, b) in inv.s3_buckets() {
        if b.encryption.is_none()
            && (r.is_unknown("server_side_encryption_configuration")
                || r.raw.get("managed_outside_plan").is_some())
        {
            continue; // computed at apply time or not visible: cannot tell
        }
        out.checked(r);
        if b.encryption.is_none() {
            out.report(
                Violation::new(
                    r,
                    "s3-default-encryption-not-configured",
                    format!(
                        "Bucket '{}' has no explicit default encryption; it relies on implicit SSE-S3 with an AWS-owned key",
                        b.name
                    ),
                )
                .evidence("effective_encryption", "SSE-S3 (AES256), AWS default since 2023-01-05"),
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy_doc::PolicyDocument;
    use crate::rules::testutil::*;

    fn public_policy() -> Sourced<PolicyDocument> {
        Sourced::new(
            PolicyDocument::parse(
                r#"{"Statement":[{"Sid":"PublicRead","Effect":"Allow","Principal":"*","Action":"s3:GetObject","Resource":"arn:aws:s3:::b/*"}]}"#,
            )
            .unwrap(),
            "s3:GetBucketPolicy",
        )
    }

    fn off() -> Option<Sourced<PublicAccessBlock>> {
        Some(Sourced::new(PublicAccessBlock::default(), "test"))
    }

    #[test]
    fn public_policy_reported_when_not_blocked() {
        let b = S3Bucket {
            name: "b".into(),
            policy: Some(public_policy()),
            public_access_block: off(),
            ..Default::default()
        };
        let v = run(
            "aws-s3-public-bucket",
            vec![resource("b", Spec::S3Bucket(b))],
        );
        assert_eq!(causes(&v), ["s3-public-bucket-policy"]);
        assert_eq!(v[0].severity, Some(Severity::High));
    }

    #[test]
    fn restrict_public_buckets_at_account_neutralises_policy() {
        let b = S3Bucket {
            name: "b".into(),
            policy: Some(public_policy()),
            account_public_access_block: Some(Sourced::new(
                PublicAccessBlock {
                    restrict_public_buckets: true,
                    ..Default::default()
                },
                "account",
            )),
            ..Default::default()
        };
        let v = run(
            "aws-s3-public-bucket",
            vec![resource("b", Spec::S3Bucket(b))],
        );
        assert!(v.is_empty());
    }

    #[test]
    fn acl_path_distinguished_from_policy_path() {
        let b = S3Bucket {
            name: "b".into(),
            acl: Some(Sourced::new(
                BucketAcl {
                    canned: None,
                    grants: vec![AclGrant {
                        grantee_type: "Group".into(),
                        uri: Some(ALL_USERS_URI.into()),
                        permission: "READ".into(),
                    }],
                },
                "s3:GetBucketAcl",
            )),
            account_public_access_block: off(),
            ..Default::default()
        };
        let v = run(
            "aws-s3-public-bucket",
            vec![resource("b", Spec::S3Bucket(b))],
        );
        assert_eq!(causes(&v), ["s3-public-acl"]);
    }

    #[test]
    fn bucket_owner_enforced_disables_acl_path() {
        let b = S3Bucket {
            name: "b".into(),
            acl: Some(Sourced::new(
                BucketAcl {
                    canned: Some("public-read".into()),
                    grants: vec![],
                },
                "x",
            )),
            object_ownership: Some("BucketOwnerEnforced".into()),
            ..Default::default()
        };
        assert!(
            run(
                "aws-s3-public-bucket",
                vec![resource("b", Spec::S3Bucket(b))]
            )
            .is_empty()
        );
    }

    #[test]
    fn public_read_write_is_critical() {
        let b = S3Bucket {
            name: "b".into(),
            acl: Some(Sourced::new(
                BucketAcl {
                    canned: Some("public-read-write".into()),
                    grants: vec![],
                },
                "x",
            )),
            ..Default::default()
        };
        let v = run(
            "aws-s3-public-bucket",
            vec![tf_resource("b", Spec::S3Bucket(b))],
        );
        assert_eq!(v[0].severity, Some(Severity::Critical));
    }

    #[test]
    fn pab_rule_names_missing_level() {
        let b = S3Bucket {
            name: "b".into(),
            account_public_access_block: off(),
            ..Default::default()
        };
        let v = run(
            "aws-s3-public-access-block",
            vec![resource("b", Spec::S3Bucket(b))],
        );
        assert_eq!(causes(&v), ["s3-pab-missing-account-disabled"]);
    }
}

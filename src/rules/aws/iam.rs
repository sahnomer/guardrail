//! IAM rules.
//!
//! "Someone has admin" can come from a customer-managed policy with `Action: "*"`, an inline
//! policy, an attached AWS-managed `AdministratorAccess`, or an `Allow` + `NotAction` statement
//! that grants everything except a short deny-list. Each is reported with its own cause.

use crate::engine::{Domain, Outcome, RuleMeta, Severity, Violation};
use crate::model::*;
use crate::policy_doc::Statement;
use crate::rules::BuiltinRule;

pub fn rules() -> Vec<BuiltinRule> {
    vec![
        BuiltinRule::new(
            RuleMeta::builtin(
                "aws-iam-wildcard-admin",
                "IAM policy grants full administrative privileges",
                Severity::High,
                Domain::Aws,
            )
            .rationale(
                "Policies granting \"*\" on \"*\" defeat least privilege: a leaked credential or a \
                 compromised workload becomes a full account takeover. CIS requires that no such \
                 policy is attached.",
            )
            .remediation(
                "Replace the wildcard with the specific actions and resources the principal needs \
                 (IAM Access Analyzer can generate a policy from CloudTrail activity). Keep true \
                 break-glass admin in a separate, monitored role behind MFA.",
            )
            .terraform_fix(
                r#"
                data "aws_iam_policy_document" "app" {
                  statement {
                    actions   = ["s3:GetObject", "s3:PutObject"]
                    resources = ["${aws_s3_bucket.data.arn}/*"]
                  }
                }
                "#,
            )
            .reference("https://docs.aws.amazon.com/IAM/latest/UserGuide/best-practices.html#grant-least-privilege"),
            check_wildcard_admin,
        ),
        BuiltinRule::new(
            RuleMeta::builtin(
                "aws-iam-passrole-wildcard",
                "IAM policy allows iam:PassRole on any role",
                Severity::High,
                Domain::Aws,
            )
            .rationale(
                "iam:PassRole on \"*\" lets a principal hand any role, including admin roles, to a \
                 service it controls (EC2, Lambda, ECS, Glue...), which is a well-known privilege \
                 escalation path.",
            )
            .remediation(
                "Scope iam:PassRole to the specific role ARNs and add an iam:PassedToService condition.",
            )
            .terraform_fix(
                r#"
                statement {
                  actions   = ["iam:PassRole"]
                  resources = [aws_iam_role.task.arn]
                  condition {
                    test     = "StringEquals"
                    variable = "iam:PassedToService"
                    values   = ["ecs-tasks.amazonaws.com"]
                  }
                }
                "#,
            ),
            check_passrole,
        ),
        BuiltinRule::new(
            RuleMeta::builtin(
                "aws-iam-user-keys-no-mfa",
                "IAM user has active access keys but no MFA",
                Severity::Medium,
                Domain::Aws,
            )
            .rationale(
                "Long-lived access keys are the most commonly leaked AWS credential. A user with keys \
                 and no MFA device has no second factor protecting either the keys or the console.",
            )
            .remediation(
                "Prefer IAM Identity Center or roles with short-lived credentials. If a user must \
                 exist, enforce MFA and rotate or remove the access keys.",
            )
            .terraform_fix(
                r#"
                # Replace static keys for CI with OIDC federation:
                resource "aws_iam_openid_connect_provider" "github" {
                  url            = "https://token.actions.githubusercontent.com"
                  client_id_list = ["sts.amazonaws.com"]
                }
                "#,
            ),
            check_user_keys,
        ),
    ]
}

fn describe_attachment(p: &IamPolicy) -> String {
    if p.attached_to.is_empty() {
        "not attached".into()
    } else {
        p.attached_to.join(", ")
    }
}

fn check_wildcard_admin(inv: &Inventory, out: &mut Outcome) {
    for (r, p) in inv.iam_policies() {
        let Some(doc) = &p.document else { continue };
        out.checked(r);
        let full = doc.statements().find(|s| s.is_full_admin());
        let not_action = doc.statements().find(|s| s.is_not_action_allow());
        let (cause, statement, what) = match (full, not_action, &p.kind) {
            (Some(s), _, IamPolicyKind::AwsManagedAttachment) => (
                "iam-admin-managed-policy-attached",
                s,
                "AWS-managed policy grants \"*\" on \"*\"",
            ),
            (Some(s), _, IamPolicyKind::Inline) => (
                "iam-wildcard-inline-policy",
                s,
                "inline policy grants \"*\" on \"*\"",
            ),
            (Some(s), _, IamPolicyKind::CustomerManaged) => (
                "iam-wildcard-admin-policy",
                s,
                "customer-managed policy grants \"*\" on \"*\"",
            ),
            (None, Some(s), _) => (
                "iam-notaction-allow",
                s,
                "Allow + NotAction on \"*\" grants every action except the listed ones",
            ),
            (None, None, _) => continue,
        };
        let unattached = p.attached_to.is_empty() && p.kind == IamPolicyKind::CustomerManaged;
        let mut v = Violation::new(r, cause, format!("Policy '{}': {what}", p.name))
            .evidence("policy_kind", format!("{:?}", p.kind))
            .evidence("attached_to", describe_attachment(p))
            .evidence(
                "statement",
                serde_json::to_string(statement).unwrap_or_default(),
            );
        if let Some(arn) = &p.arn {
            v = v.evidence("policy_arn", arn.clone());
        }
        if unattached {
            v = v.severity(Severity::Medium).evidence(
                "note",
                "policy is not attached to any principal in the inputs; severity reduced",
            );
        }
        out.report(v);
    }
}

/// Services that run the caller's code with the passed role, so passing an admin role to them is
/// a privilege escalation. Matched against the first label of `ecs-tasks.amazonaws.com`.
const CODE_RUNNING_SERVICES: &[&str] = &[
    "apprunner",
    "batch",
    "bedrock-agentcore",
    "cloudformation",
    "codebuild",
    "codepipeline",
    "datapipeline",
    "ec2",
    "ecs",
    "ecs-tasks",
    "eks",
    "elasticmapreduce",
    "glue",
    "imagebuilder",
    "lambda",
    "pods",
    "sagemaker",
    "ssm",
    "states",
];

/// Which services a `iam:PassRole` statement can hand a role to.
#[derive(Debug, PartialEq)]
enum PassRoleReach {
    AnyService,
    /// Limited by `iam:PassedToService`, but at least one service runs the caller's code.
    CodeRunning(Vec<String>),
    /// Limited to services that do not run the caller's code.
    Limited(Vec<String>),
}

impl PassRoleReach {
    fn of(st: &Statement) -> Self {
        const KEY: &str = "iam:PassedToService";
        // Every PassRole request carries this key, so `IfExists` limits it as well.
        let limited = st.pins(KEY)
            || st.conditions().iter().any(|c| {
                c.key.eq_ignore_ascii_case(KEY) && c.is_positive_match() && c.is_if_exists()
            });
        if !limited {
            return Self::AnyService;
        }
        let services: Vec<String> = st
            .conditions()
            .into_iter()
            .filter(|c| c.key.eq_ignore_ascii_case(KEY) && c.is_positive_match())
            .flat_map(|c| c.values)
            .collect();
        let runs_code = |s: &String| {
            let name = s.split('.').next().unwrap_or_default().to_ascii_lowercase();
            name.contains('*') || CODE_RUNNING_SERVICES.contains(&name.as_str())
        };
        if services.iter().any(runs_code) {
            Self::CodeRunning(services)
        } else {
            Self::Limited(services)
        }
    }

    fn severity(&self) -> Severity {
        match self {
            Self::AnyService => Severity::High,
            Self::CodeRunning(_) => Severity::Medium,
            Self::Limited(_) => Severity::Low,
        }
    }

    fn describe(&self) -> String {
        match self {
            Self::AnyService => "to any service".into(),
            Self::CodeRunning(s) => format!(
                "only to {} (runs the caller's code, so an admin role can still be abused)",
                s.join(", ")
            ),
            Self::Limited(s) => format!("only to {}", s.join(", ")),
        }
    }
}

fn check_passrole(inv: &Inventory, out: &mut Outcome) {
    for (r, p) in inv.iam_policies() {
        let Some(doc) = &p.document else { continue };
        out.checked(r);
        // Full-admin statements also match; they are reported by aws-iam-wildcard-admin.
        // A policy may hold several PassRole statements: report the least restricted one.
        let worst = doc
            .statements()
            .filter(|s| s.is_passrole_wildcard() && !s.is_full_admin())
            .map(|s| (PassRoleReach::of(s), s))
            .max_by_key(|(reach, _)| reach.severity());
        if let Some((reach, st)) = worst {
            out.report(
                Violation::new(
                    r,
                    "iam-passrole-wildcard",
                    format!(
                        "Policy '{}' allows iam:PassRole on every role, {}",
                        p.name,
                        reach.describe()
                    ),
                )
                .severity(reach.severity())
                .evidence("actions", st.actions().collect::<Vec<_>>().join(", "))
                .evidence("resources", st.resources().collect::<Vec<_>>().join(", "))
                .evidence("passed_to_service", reach.describe())
                .evidence("attached_to", describe_attachment(p)),
            );
        }
    }
}

fn check_user_keys(inv: &Inventory, out: &mut Outcome) {
    for (r, u) in inv.iam_users() {
        let (Some(keys), Some(mfa)) = (u.active_access_keys, u.mfa_enabled) else {
            continue; // Terraform cannot express MFA association; only live posture can tell.
        };
        out.checked(r);
        if keys > 0 && !mfa {
            out.report(
                Violation::new(
                    r,
                    "iam-user-access-key-no-mfa",
                    format!(
                        "IAM user '{}' has {keys} active access key(s) and no MFA device",
                        u.name
                    ),
                )
                .evidence("active_access_keys", keys.to_string())
                .evidence("mfa_devices", "0"),
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy_doc::PolicyDocument;
    use crate::rules::testutil::*;

    fn policy(kind: IamPolicyKind, doc: &str, attached: &[&str]) -> Spec {
        Spec::IamPolicy(IamPolicy {
            name: "p".into(),
            kind,
            arn: None,
            document: Some(PolicyDocument::parse(doc).unwrap()),
            attached_to: attached.iter().map(|s| s.to_string()).collect(),
        })
    }

    const ADMIN: &str = r#"{"Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}"#;

    #[test]
    fn causes_follow_policy_kind() {
        let v = run(
            "aws-iam-wildcard-admin",
            vec![
                resource(
                    "a",
                    policy(IamPolicyKind::CustomerManaged, ADMIN, &["role/ci"]),
                ),
                resource("b", policy(IamPolicyKind::Inline, ADMIN, &["user/bob"])),
                resource(
                    "c",
                    policy(IamPolicyKind::AwsManagedAttachment, ADMIN, &["role/ops"]),
                ),
                resource(
                    "d",
                    policy(
                        IamPolicyKind::CustomerManaged,
                        r#"{"Statement":[{"Effect":"Allow","NotAction":"iam:*","Resource":"*"}]}"#,
                        &["role/x"],
                    ),
                ),
            ],
        );
        assert_eq!(
            causes(&v),
            [
                "iam-wildcard-admin-policy",
                "iam-wildcard-inline-policy",
                "iam-admin-managed-policy-attached",
                "iam-notaction-allow"
            ]
        );
    }

    #[test]
    fn unattached_policy_is_downgraded() {
        let v = run(
            "aws-iam-wildcard-admin",
            vec![resource(
                "a",
                policy(IamPolicyKind::CustomerManaged, ADMIN, &[]),
            )],
        );
        assert_eq!(v[0].severity, Some(Severity::Medium));
    }

    #[test]
    fn passrole_not_double_reported_for_full_admin() {
        let v = run(
            "aws-iam-passrole-wildcard",
            vec![
                resource(
                    "admin",
                    policy(IamPolicyKind::CustomerManaged, ADMIN, &["r"]),
                ),
                resource(
                    "pr",
                    policy(
                        IamPolicyKind::CustomerManaged,
                        r#"{"Statement":[{"Effect":"Allow","Action":["ec2:RunInstances","iam:PassRole"],"Resource":"*"}]}"#,
                        &["r"],
                    ),
                ),
            ],
        );
        assert_eq!(v.len(), 1);
        assert_eq!(v[0].resource_id, "pr");
    }

    #[test]
    fn passrole_severity_follows_passed_to_service() {
        let with = |condition: &str| {
            let v = run(
                "aws-iam-passrole-wildcard",
                vec![resource(
                    "p",
                    policy(
                        IamPolicyKind::AwsManagedAttachment,
                        &format!(
                            r#"{{"Statement":[{{"Effect":"Allow","Action":"iam:PassRole","Resource":"*","Condition":{condition}}}]}}"#
                        ),
                        &["role/app"],
                    ),
                )],
            );
            v[0].severity
        };
        let equals = |svc: &str| {
            with(&format!(
                r#"{{"StringEquals":{{"iam:PassedToService":{svc}}}}}"#
            ))
        };
        assert_eq!(
            equals(r#""wellarchitected.amazonaws.com""#),
            Some(Severity::Low)
        );
        assert_eq!(
            equals(r#""ecs-tasks.amazonaws.com""#),
            Some(Severity::Medium)
        );
        assert_eq!(
            equals(r#"["wellarchitected.amazonaws.com","lambda.amazonaws.com"]"#),
            Some(Severity::Medium)
        );
        assert_eq!(
            with(
                r#"{"StringEqualsIfExists":{"iam:PassedToService":"wellarchitected.amazonaws.com"}}"#
            ),
            Some(Severity::Low)
        );
        // Conditions that do not limit the service.
        assert_eq!(with("{}"), Some(Severity::High));
        assert_eq!(
            with(r#"{"StringNotEquals":{"iam:PassedToService":"ec2.amazonaws.com"}}"#),
            Some(Severity::High)
        );
    }

    #[test]
    fn user_keys_without_mfa() {
        let user = |keys, mfa| {
            Spec::IamUser(IamUser {
                name: "u".into(),
                active_access_keys: Some(keys),
                mfa_enabled: mfa,
            })
        };
        let v = run(
            "aws-iam-user-keys-no-mfa",
            vec![
                resource("bad", user(1, Some(false))),
                resource("ok", user(1, Some(true))),
                resource("tf", user(1, None)),
            ],
        );
        assert_eq!(v.len(), 1);
        assert_eq!(v[0].resource_id, "bad");
    }
}

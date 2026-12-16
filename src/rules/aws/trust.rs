//! IAM role trust rules: who can *assume* a role.
//!
//! A role trusting an OIDC identity provider (GitHub Actions, GitLab, Terraform Cloud, EKS IRSA,
//! Bitbucket, CircleCI, Google, Cognito, ...) is only as narrow as its `Condition` block. Several
//! issuers are multi-tenant: `token.actions.githubusercontent.com` signs tokens for *every*
//! repository on github.com, `app.terraform.io` for every Terraform Cloud organisation. A trust
//! policy that checks only `aud` (which is the same constant for everyone) therefore lets any
//! GitHub repository in the world assume the role. This is a real, actively exploited class
//! (Datadog Security Labs, Wiz, Tinder, Palo Alto Unit 42 research).
//!
//! The rule classifies each `sts:AssumeRoleWithWebIdentity` statement:
//!
//! | cause | meaning |
//! |---|---|
//! | `iam-oidc-trust-no-conditions` | no `Condition` at all |
//! | `iam-oidc-trust-missing-subject-condition` | conditions exist (often only `aud`) but no positive `sub` match |
//! | `iam-oidc-trust-wildcard-subject` | `sub` is a `*Like` wildcard over the tenant part (`repo:*`, `project_path:*`, `system:serviceaccount:*`) |
//! | `iam-oidc-trust-broad-subject` | `sub` admits every repo/project/workspace/service account of one organisation (configurable) |
//! | `iam-oidc-trust-subject-not-allowed` | `sub` outside `oidc.allowed_subjects` |
//! | `iam-oidc-trust-missing-audience-condition` | Cognito / Google / Facebook / Amazon trust without the app/pool audience |
//! | `iam-oidc-trust-literal-wildcard` | `StringEquals` with a `*`: compared literally, never matches |
//!
//! Severity reflects the issuer's tenancy (multi-tenant issuers are worse) and is raised further
//! by the context layer when the role can write or read sensitive data (see [`crate::context`]).

use crate::context::{Context, PrivilegeLevel};
use crate::engine::{Domain, Outcome, Rule, RuleMeta, Severity, Violation};
use crate::model::*;
use crate::policy_doc::{ConditionEntry, Statement};
use crate::rules::BuiltinRule;
use crate::settings::{OidcSettings, OrgWidePolicy, Settings};
use crate::util::wildcard_match;

pub const OIDC_RULE: &str = "aws-iam-oidc-trust";
pub const PUBLIC_TRUST_RULE: &str = "aws-iam-role-trust-public";
pub const CROSS_ACCOUNT_RULE: &str = "aws-iam-cross-account-trust";

/// Rules that need [`Settings`].
pub fn rules(settings: &Settings) -> Vec<Box<dyn Rule>> {
    vec![
        Box::new(OidcTrustRule {
            meta: oidc_meta(),
            settings: settings.oidc.clone(),
        }),
        Box::new(CrossAccountTrustRule {
            meta: cross_account_meta(),
            trusted_accounts: settings.trust.trusted_accounts.clone(),
        }),
        Box::new(BuiltinRule::new(public_meta(), check_public_trust)),
    ]
}

fn oidc_meta() -> RuleMeta {
    RuleMeta::builtin(
        OIDC_RULE,
        "Role trusts an OIDC identity provider without pinning the subject",
        Severity::High,
        Domain::Aws,
    )
    .rationale(
        "sts:AssumeRoleWithWebIdentity trusts every token the identity provider signs. Issuers such \
         as token.actions.githubusercontent.com, gitlab.com and app.terraform.io sign tokens for \
         every customer, and the `aud` claim is the same constant for all of them. Without a \
         positive condition on the subject (`<issuer>:sub`, e.g. repo:org/app:ref:refs/heads/main \
         or system:serviceaccount:ns:sa), anyone who can run a workflow, pipeline or pod against \
         that issuer can assume the role. A wildcard over the organisation part is equivalent.",
    )
    .remediation(
        "Add a StringEquals (or StringLike without a wildcard in the owner/org part) condition on \
         `<issuer>:sub` that names the exact repository and branch or environment (GitHub), \
         project path and ref (GitLab), organisation/workspace/run phase (Terraform Cloud) or \
         namespace and service account (EKS). Keep the `aud` check. Use one role per repository \
         or workload; protect deploy environments with required reviewers.",
    )
    .terraform_fix(
        r#"
        data "aws_iam_policy_document" "github_deploy_trust" {
          statement {
            actions = ["sts:AssumeRoleWithWebIdentity"]
            principals {
              type        = "Federated"
              identifiers = [aws_iam_openid_connect_provider.github.arn]
            }
            condition {
              test     = "StringEquals"
              variable = "token.actions.githubusercontent.com:aud"
              values   = ["sts.amazonaws.com"]
            }
            condition {
              test     = "StringEquals"
              variable = "token.actions.githubusercontent.com:sub"
              values   = ["repo:example-org/payments-service:environment:production"]
            }
          }
        }
        "#,
    )
    .reference("https://securitylabs.datadoghq.com/articles/exploring-github-to-aws-keyless-authentication-flaws/")
    .reference("https://docs.github.com/en/actions/security-for-github-actions/security-hardening-your-deployments/configuring-openid-connect-in-amazon-web-services")
    .reference("https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_create_for-idp_oidc.html")
}

fn public_meta() -> RuleMeta {
    RuleMeta::builtin(
        PUBLIC_TRUST_RULE,
        "Role can be assumed by any AWS principal",
        Severity::Critical,
        Domain::Aws,
    )
    .rationale(
        "A trust policy with Principal \"*\" (or {\"AWS\": \"*\"}) lets any IAM principal in any \
         AWS account call sts:AssumeRole on the role. sts:ExternalId does not identify the caller; \
         only conditions such as aws:PrincipalOrgID, aws:PrincipalAccount or aws:PrincipalArn do.",
    )
    .remediation(
        "Name the trusted account or role ARN in Principal, or keep \"*\" only together with an \
         aws:PrincipalOrgID / aws:PrincipalAccount condition.",
    )
    .terraform_fix(
        r#"
        statement {
          actions = ["sts:AssumeRole"]
          principals {
            type        = "AWS"
            identifiers = ["arn:aws:iam::123456789012:role/ci-runner"]
          }
        }
        "#,
    )
}

fn cross_account_meta() -> RuleMeta {
    RuleMeta::builtin(
        CROSS_ACCOUNT_RULE,
        "Role trusts another AWS account without an external ID",
        Severity::Medium,
        Domain::Aws,
    )
    .rationale(
        "A vendor that assumes roles in many customer accounts can be tricked into using yours: \
         another customer enters your role ARN in the vendor's console and the vendor, which your \
         role trusts, acts on their behalf (the confused deputy problem). sts:ExternalId, a value \
         the vendor generates per customer, stops this. It is not needed between accounts you own.",
    )
    .remediation(
        "For a third party, require the external ID it assigned to you. For your own accounts, add \
         an aws:PrincipalOrgID condition or list them under trust.trusted_accounts in the settings \
         file.",
    )
    .terraform_fix(
        r#"
        statement {
          actions = ["sts:AssumeRole"]
          principals {
            type        = "AWS"
            identifiers = ["arn:aws:iam::444455556666:root"] # the vendor's account
          }
          condition {
            test     = "StringEquals"
            variable = "sts:ExternalId"
            values   = [var.vendor_external_id]
          }
        }
        "#,
    )
    .reference("https://docs.aws.amazon.com/IAM/latest/UserGuide/confused-deputy.html")
}

// ---------------------------------------------------------------------------------------------
// Identity providers
// ---------------------------------------------------------------------------------------------

/// How a subject value is scoped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SubjectScope {
    /// No wildcard (or wildcard only in branch/environment/phase of one repo/workspace).
    Exact,
    /// Wildcard over the branch/ref/environment of one repository or workspace.
    RepoWide,
    /// Every repository/project/workspace/service account of one organisation or namespace.
    OrgWide(String),
    /// Wildcard over the organisation / tenant part: other customers match.
    AnyTenant,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProviderKind {
    GitHubActions,
    GitLab,
    TerraformCloud,
    EksIrsa,
    Bitbucket,
    CircleCi,
    Google,
    Cognito,
    Facebook,
    LoginWithAmazon,
    Other,
}

#[derive(Debug, Clone)]
pub struct Provider {
    pub kind: ProviderKind,
    /// Issuer as used in condition keys (`token.actions.githubusercontent.com`).
    pub issuer: String,
    /// Tokens of other customers are signed by the same issuer.
    pub multi_tenant: bool,
}

impl Provider {
    pub fn label(&self) -> &'static str {
        match self.kind {
            ProviderKind::GitHubActions => "GitHub Actions",
            ProviderKind::GitLab => "GitLab CI",
            ProviderKind::TerraformCloud => "Terraform Cloud/Enterprise",
            ProviderKind::EksIrsa => "EKS IRSA",
            ProviderKind::Bitbucket => "Bitbucket Pipelines",
            ProviderKind::CircleCi => "CircleCI",
            ProviderKind::Google => "Google",
            ProviderKind::Cognito => "Amazon Cognito identity pools",
            ProviderKind::Facebook => "Facebook",
            ProviderKind::LoginWithAmazon => "Login with Amazon",
            ProviderKind::Other => "OIDC provider",
        }
    }

    /// Who can mint a token for this issuer when the subject is not pinned.
    pub fn blast_radius(&self) -> &'static str {
        match self.kind {
            ProviderKind::GitHubActions if self.multi_tenant => {
                "any GitHub Actions workflow in any repository on github.com"
            }
            ProviderKind::GitHubActions => "any workflow in the GitHub Enterprise",
            ProviderKind::GitLab if self.multi_tenant => {
                "any GitLab CI job of any project on gitlab.com"
            }
            ProviderKind::GitLab => "any CI job on the GitLab instance",
            ProviderKind::TerraformCloud if self.multi_tenant => {
                "any run of any workspace in any Terraform Cloud organisation"
            }
            ProviderKind::TerraformCloud => "any run on the Terraform Enterprise instance",
            ProviderKind::EksIrsa => "any pod / service account in the EKS cluster",
            ProviderKind::Bitbucket => "any pipeline of any repository in the Bitbucket workspace",
            ProviderKind::CircleCi => "any job of any project in the CircleCI organisation",
            ProviderKind::Google => "any Google account through any OAuth client",
            ProviderKind::Cognito => "any Cognito identity pool in any AWS account",
            ProviderKind::Facebook | ProviderKind::LoginWithAmazon => {
                "any user of any application of the provider"
            }
            ProviderKind::Other => "any identity the provider issues tokens for",
        }
    }

    /// Providers whose identity check is the audience (app/pool id) rather than `sub`.
    fn audience_claim(&self) -> Option<&'static str> {
        match self.kind {
            ProviderKind::Google | ProviderKind::Cognito => Some("aud"),
            ProviderKind::Facebook | ProviderKind::LoginWithAmazon => Some("app_id"),
            _ => None,
        }
    }

    fn example_subject(&self) -> &'static str {
        match self.kind {
            ProviderKind::GitHubActions => "repo:<org>/<repo>:environment:<env>",
            ProviderKind::GitLab => "project_path:<group>/<project>:ref_type:branch:ref:main",
            ProviderKind::TerraformCloud => {
                "organization:<org>:project:<project>:workspace:<ws>:run_phase:apply"
            }
            ProviderKind::EksIrsa => "system:serviceaccount:<namespace>:<serviceaccount>",
            ProviderKind::Bitbucket => "{<repository-uuid>}:*",
            ProviderKind::CircleCi => "org/<org-id>/project/<project-id>/user/*",
            _ => "<subject>",
        }
    }

    /// Classify a subject value used with a `*Like` operator.
    pub fn subject_scope(&self, value: &str) -> SubjectScope {
        let wild = |s: &str| s.contains('*') || s.contains('?');
        if !wild(value) {
            return SubjectScope::Exact;
        }
        if value.trim_matches('*').is_empty() {
            return SubjectScope::AnyTenant;
        }
        match self.kind {
            ProviderKind::GitHubActions => {
                // repo:OWNER/REPO:<context>
                let Some(rest) = value.strip_prefix("repo:") else {
                    return generic_scope(value, ':', 1);
                };
                let (owner_repo, context) = rest.split_once(':').unwrap_or((rest, ""));
                let Some((owner, repo)) = owner_repo.split_once('/') else {
                    return SubjectScope::AnyTenant; // `repo:org*` also matches `repo:org-evil/...`
                };
                if wild(owner) {
                    SubjectScope::AnyTenant
                } else if wild(repo) {
                    SubjectScope::OrgWide(owner.to_string())
                } else if wild(context) {
                    SubjectScope::RepoWide
                } else {
                    SubjectScope::Exact
                }
            }
            ProviderKind::GitLab => {
                // project_path:GROUP/SUB/PROJECT:ref_type:branch:ref:main
                let Some(rest) = value.strip_prefix("project_path:") else {
                    return generic_scope(value, ':', 1);
                };
                let (path, context) = rest.split_once(':').unwrap_or((rest, ""));
                let Some((group, project)) = path.split_once('/') else {
                    return SubjectScope::AnyTenant;
                };
                if wild(group) {
                    SubjectScope::AnyTenant
                } else if wild(project) {
                    SubjectScope::OrgWide(group.to_string())
                } else if wild(context) {
                    SubjectScope::RepoWide
                } else {
                    SubjectScope::Exact
                }
            }
            ProviderKind::TerraformCloud => {
                // organization:ORG:project:P:workspace:W:run_phase:R
                let parts: Vec<&str> = value.split(':').collect();
                let org = parts.get(1).copied().unwrap_or("*");
                if parts.first() != Some(&"organization") || wild(org) {
                    return SubjectScope::AnyTenant;
                }
                match parts.iter().position(|p| wild(p)) {
                    Some(i) if i <= 5 => SubjectScope::OrgWide(org.to_string()),
                    _ => SubjectScope::RepoWide,
                }
            }
            ProviderKind::EksIrsa => {
                // system:serviceaccount:NS:SA
                let parts: Vec<&str> = value.split(':').collect();
                if parts.len() < 4
                    || parts[..3].iter().any(|p| wild(p))
                    || parts[0] != "system"
                    || parts[1] != "serviceaccount"
                {
                    SubjectScope::AnyTenant
                } else {
                    SubjectScope::OrgWide(format!("namespace {}", parts[2]))
                }
            }
            ProviderKind::CircleCi => generic_scope(value, '/', 2),
            ProviderKind::Bitbucket => {
                let first = value.split(':').next().unwrap_or("");
                if wild(first) {
                    SubjectScope::AnyTenant
                } else {
                    SubjectScope::RepoWide
                }
            }
            _ => generic_scope(value, ':', 1),
        }
    }
}

/// Position-based fallback: a wildcard in the first `tenant_segments` segments matches other
/// tenants, the next two segments mean "organisation-wide", later ones "repository-wide".
fn generic_scope(value: &str, sep: char, tenant_segments: usize) -> SubjectScope {
    let parts: Vec<&str> = value.split(sep).collect();
    match parts
        .iter()
        .position(|p| p.contains('*') || p.contains('?'))
    {
        Some(i) if i <= tenant_segments => SubjectScope::AnyTenant,
        Some(i) if i <= tenant_segments + 2 => {
            SubjectScope::OrgWide(parts.get(tenant_segments).unwrap_or(&"").to_string())
        }
        _ => SubjectScope::RepoWide,
    }
}

/// Identify the provider from a Federated principal value (`arn:...:oidc-provider/<issuer>` or a
/// bare issuer such as `cognito-identity.amazonaws.com`).
pub fn provider_from_issuer(issuer: &str) -> Provider {
    let issuer = issuer
        .trim()
        .trim_start_matches("https://")
        .trim_end_matches('/')
        .to_ascii_lowercase();
    let (kind, multi_tenant) = if issuer == "token.actions.githubusercontent.com" {
        (ProviderKind::GitHubActions, true)
    } else if issuer.starts_with("token.actions.githubusercontent.com/") {
        (ProviderKind::GitHubActions, false) // GitHub Enterprise Cloud custom issuer
    } else if issuer == "gitlab.com" {
        (ProviderKind::GitLab, true)
    } else if issuer == "app.terraform.io" {
        (ProviderKind::TerraformCloud, true)
    } else if issuer.starts_with("oidc.eks.") && issuer.contains("/id/") {
        (ProviderKind::EksIrsa, false)
    } else if issuer.starts_with("api.bitbucket.org/") {
        (ProviderKind::Bitbucket, false)
    } else if issuer.starts_with("oidc.circleci.com/") {
        (ProviderKind::CircleCi, false)
    } else if issuer == "accounts.google.com" {
        (ProviderKind::Google, true)
    } else if issuer == "cognito-identity.amazonaws.com" {
        (ProviderKind::Cognito, true)
    } else if issuer == "graph.facebook.com" {
        (ProviderKind::Facebook, true)
    } else if issuer == "www.amazon.com" {
        (ProviderKind::LoginWithAmazon, true)
    } else if issuer.contains("gitlab") {
        (ProviderKind::GitLab, false)
    } else if issuer.contains("terraform") {
        (ProviderKind::TerraformCloud, false)
    } else {
        (ProviderKind::Other, false)
    };
    Provider {
        kind,
        issuer,
        multi_tenant,
    }
}

/// Issuer named by a Federated principal value, or `None` when it is unknown (known after apply)
/// or a SAML provider.
fn issuer_of_federated(value: &str) -> Option<String> {
    if let Some((_, rest)) = value.split_once(":oidc-provider/") {
        return Some(rest.to_string());
    }
    if value.contains(":saml-provider/") || value.contains("(known after apply)") {
        return None;
    }
    (!value.starts_with("arn:")).then(|| value.to_string())
}

fn is_web_identity_statement(st: &Statement) -> bool {
    st.is_allow()
        && st.allows_action("sts:AssumeRoleWithWebIdentity")
        && st
            .principal
            .as_ref()
            .is_some_and(|p| !p.of_type("Federated").is_empty())
}

/// The providers a statement trusts. When the Federated value is unknown at plan time the issuer
/// is inferred from the condition keys (`token.actions.githubusercontent.com:aud`).
fn providers_of(st: &Statement) -> Vec<Provider> {
    let federated: Vec<&str> = st
        .principal
        .as_ref()
        .map(|p| p.of_type("Federated"))
        .unwrap_or_default();
    let mut out: Vec<Provider> = federated
        .iter()
        .filter_map(|f| issuer_of_federated(f))
        .map(|i| provider_from_issuer(&i))
        .collect();
    if out.is_empty() {
        let mut issuers: Vec<String> = st
            .conditions()
            .iter()
            .map(|c| c.provider().to_ascii_lowercase())
            .filter(|p| !p.is_empty() && !p.starts_with("aws") && !p.starts_with("sts"))
            .collect();
        issuers.dedup();
        out = issuers.iter().map(|i| provider_from_issuer(i)).collect();
        if out.is_empty() && federated.iter().any(|f| !f.contains(":saml-provider/")) {
            out.push(provider_from_issuer("(known after apply)"));
        }
    }
    out
}

fn conditions_for<'a>(
    conds: &'a [ConditionEntry],
    provider: &Provider,
    claim: &str,
) -> Vec<&'a ConditionEntry> {
    conds
        .iter()
        .filter(|c| c.claim().eq_ignore_ascii_case(claim))
        .filter(|c| {
            let p = c.provider().to_ascii_lowercase();
            p == provider.issuer || provider.kind == ProviderKind::Other
        })
        .collect()
}

/// One problem with one statement of a trust policy.
#[derive(Debug, Clone)]
pub struct TrustIssue {
    pub cause: &'static str,
    pub severity: Severity,
    pub message: String,
    pub evidence: Vec<(&'static str, String)>,
}

/// Analyse the web-identity statements of a trust policy.
pub fn analyse_web_identity(
    doc: &crate::policy_doc::PolicyDocument,
    settings: &OidcSettings,
    privileged: bool,
) -> Vec<TrustIssue> {
    let mut out = Vec::new();
    for (idx, st) in doc.statements().enumerate() {
        if !is_web_identity_statement(st) {
            continue;
        }
        let sid = st.sid.clone().unwrap_or_else(|| format!("#{idx}"));
        let conds = st.conditions();
        let rendered: Vec<String> = conds.iter().map(ConditionEntry::render).collect();
        let cond_text = if rendered.is_empty() {
            "none".to_string()
        } else {
            rendered.join("; ")
        };
        let federated = st
            .principal
            .as_ref()
            .map(|p| p.of_type("Federated").join(", "))
            .unwrap_or_default();
        for provider in providers_of(st) {
            let base_ev = |extra: Vec<(&'static str, String)>| {
                let mut ev = vec![
                    ("statement", sid.clone()),
                    ("federated_principal", federated.clone()),
                    (
                        "identity_provider",
                        format!("{} ({})", provider.label(), provider.issuer),
                    ),
                    ("action", "sts:AssumeRoleWithWebIdentity".to_string()),
                    ("conditions", cond_text.clone()),
                ];
                ev.extend(extra);
                ev
            };
            let tenancy_sev = if provider.multi_tenant {
                Severity::High
            } else {
                Severity::Medium
            };

            if conds.is_empty() {
                out.push(TrustIssue {
                    cause: "iam-oidc-trust-no-conditions",
                    severity: if provider.multi_tenant {
                        Severity::Critical
                    } else {
                        Severity::High
                    },
                    message: format!(
                        "Trust policy allows sts:AssumeRoleWithWebIdentity from {} ({}) with no conditions: {} can assume this role",
                        provider.label(),
                        provider.issuer,
                        provider.blast_radius()
                    ),
                    evidence: base_ev(vec![(
                        "missing",
                        format!("{}:sub condition (and every other condition)", provider.issuer),
                    )]),
                });
                continue;
            }

            if let Some(aud_claim) = provider.audience_claim() {
                let aud = conditions_for(&conds, &provider, aud_claim);
                if !aud.iter().any(|c| c.is_positive_match()) {
                    out.push(TrustIssue {
                        cause: "iam-oidc-trust-missing-audience-condition",
                        severity: if provider.kind == ProviderKind::Cognito {
                            Severity::Critical
                        } else {
                            Severity::High
                        },
                        message: format!(
                            "Trust in {} does not pin {}:{} to your application/identity pool: {} can assume this role",
                            provider.label(),
                            provider.issuer,
                            aud_claim,
                            provider.blast_radius()
                        ),
                        evidence: base_ev(vec![(
                            "missing",
                            format!("StringEquals {}:{aud_claim}", provider.issuer),
                        )]),
                    });
                }
                continue;
            }

            let subs = conditions_for(&conds, &provider, "sub");
            let positive: Vec<&&ConditionEntry> =
                subs.iter().filter(|c| c.is_positive_match()).collect();
            if positive.is_empty() {
                let note = if subs.is_empty() {
                    format!(
                        "only {} is checked; aud is the same constant for every customer of the issuer",
                        conds
                            .iter()
                            .map(|c| c.key.clone())
                            .collect::<Vec<_>>()
                            .join(", ")
                    )
                } else {
                    "the sub condition uses a negated operator, which admits every other subject"
                        .to_string()
                };
                out.push(TrustIssue {
                    cause: "iam-oidc-trust-missing-subject-condition",
                    severity: tenancy_sev,
                    message: format!(
                        "Trust policy allows sts:AssumeRoleWithWebIdentity from {} ({}) without a {}:sub condition: {} can assume this role",
                        provider.label(),
                        provider.issuer,
                        provider.issuer,
                        provider.blast_radius()
                    ),
                    evidence: base_ev(vec![
                        ("missing", format!("{}:sub condition", provider.issuer)),
                        ("note", note),
                        (
                            "expected_subject_shape",
                            provider.example_subject().to_string(),
                        ),
                    ]),
                });
                continue;
            }

            // Positive subject conditions: classify every value.
            for c in positive {
                for v in &c.values {
                    if !c.is_like() {
                        if v.contains('*') || v.contains('?') {
                            out.push(TrustIssue {
                                cause: "iam-oidc-trust-literal-wildcard",
                                severity: Severity::Low,
                                message: format!(
                                    "{} compares '{v}' literally; '*' is only a wildcard with StringLike, so this statement never matches (StringLike was probably intended, which would then admit more subjects)",
                                    c.operator
                                ),
                                evidence: base_ev(vec![("subject", v.clone())]),
                            });
                        }
                        continue;
                    }
                    let scope = provider.subject_scope(v);
                    let allowed = settings
                        .allowed_subjects
                        .iter()
                        .any(|pat| pat == v || wildcard_match(pat, v));
                    match scope {
                        SubjectScope::AnyTenant => out.push(TrustIssue {
                            cause: "iam-oidc-trust-wildcard-subject",
                            severity: tenancy_sev,
                            message: format!(
                                "{} {}:sub '{v}' has a wildcard over the {} part: {} matching it can assume this role",
                                c.operator,
                                provider.issuer,
                                tenant_word(&provider),
                                if provider.multi_tenant {
                                    "any other customer's identity"
                                } else {
                                    "any identity of the provider"
                                }
                            ),
                            evidence: base_ev(vec![
                                ("subject", v.clone()),
                                ("operator", c.operator.clone()),
                            ]),
                        }),
                        SubjectScope::OrgWide(org) if !allowed => {
                            let report = match settings.org_wide_subjects {
                                OrgWidePolicy::Report => true,
                                OrgWidePolicy::ReportIfPrivileged => privileged,
                                OrgWidePolicy::Allow => false,
                            };
                            if report {
                                out.push(TrustIssue {
                                    cause: "iam-oidc-trust-broad-subject",
                                    severity: Severity::Medium,
                                    message: format!(
                                        "{} {}:sub '{v}' admits every {} of {org}, not one specific workload{}",
                                        c.operator,
                                        provider.issuer,
                                        member_word(&provider),
                                        if privileged {
                                            ", and the role has write or admin permissions"
                                        } else {
                                            ""
                                        }
                                    ),
                                    evidence: base_ev(vec![
                                        ("subject", v.clone()),
                                        ("scope", format!("organisation-wide ({org})")),
                                        (
                                            "configure",
                                            "accept with oidc.allowed_subjects or oidc.org_wide_subjects: allow".to_string(),
                                        ),
                                    ]),
                                });
                            }
                        }
                        _ if !settings.allowed_subjects.is_empty() && !allowed => {
                            out.push(TrustIssue {
                                cause: "iam-oidc-trust-subject-not-allowed",
                                severity: Severity::Medium,
                                message: format!(
                                    "{}:sub '{v}' is not in the configured allow-list (oidc.allowed_subjects)",
                                    provider.issuer
                                ),
                                evidence: base_ev(vec![
                                    ("subject", v.clone()),
                                    ("allowed_subjects", settings.allowed_subjects.join(", ")),
                                ]),
                            });
                        }
                        SubjectScope::RepoWide if settings.report_repo_wide && !allowed => {
                            out.push(TrustIssue {
                                cause: "iam-oidc-trust-broad-subject",
                                severity: Severity::Low,
                                message: format!(
                                    "{}:sub '{v}' admits every branch, pull request and environment of the repository",
                                    provider.issuer
                                ),
                                evidence: base_ev(vec![
                                    ("subject", v.clone()),
                                    ("scope", "repository-wide".into()),
                                ]),
                            });
                        }
                        _ => {}
                    }
                }
            }
            // Exact subjects also need an issuer-specific pairing for unknown-provider statements:
            // nothing else to check.
        }
    }
    out
}

fn tenant_word(p: &Provider) -> &'static str {
    match p.kind {
        ProviderKind::GitHubActions => "owner (organisation/user)",
        ProviderKind::GitLab => "top-level group",
        ProviderKind::TerraformCloud => "organisation",
        ProviderKind::EksIrsa => "namespace",
        ProviderKind::Bitbucket => "repository",
        ProviderKind::CircleCi => "organisation",
        _ => "tenant",
    }
}

fn member_word(p: &Provider) -> &'static str {
    match p.kind {
        ProviderKind::GitHubActions => "repository",
        ProviderKind::GitLab => "project",
        ProviderKind::TerraformCloud => "project/workspace",
        ProviderKind::EksIrsa => "service account",
        ProviderKind::CircleCi => "project",
        _ => "workload",
    }
}

// ---------------------------------------------------------------------------------------------
// Rules
// ---------------------------------------------------------------------------------------------

struct OidcTrustRule {
    meta: RuleMeta,
    settings: OidcSettings,
}

impl Rule for OidcTrustRule {
    fn meta(&self) -> &RuleMeta {
        &self.meta
    }

    fn evaluate(&self, inv: &Inventory, out: &mut Outcome) -> anyhow::Result<()> {
        let ctx = Context::build(inv);
        for (r, role) in inv.iam_roles() {
            let Some(trust) = &role.trust_policy else {
                continue;
            };
            if !trust.value.statements().any(is_web_identity_statement) {
                continue;
            }
            out.checked(r);
            let privilege = ctx.role_privilege(&r.id);
            let privileged = privilege.level >= PrivilegeLevel::Write;
            let mut seen: Vec<&'static str> = Vec::new();
            for issue in analyse_web_identity(&trust.value, &self.settings, privileged) {
                if seen.contains(&issue.cause) {
                    continue;
                }
                seen.push(issue.cause);
                let mut v = Violation::new(
                    r,
                    issue.cause,
                    format!("Role '{}': {}", role.name, issue.message),
                )
                .severity(issue.severity);
                for (k, val) in issue.evidence {
                    v = v.evidence(k, val);
                }
                v = v.evidence("trust_policy_source", trust.source.clone());
                if let Some(prev) = &role.previous_trust_policy
                    && let Some(diff) = regression_note(prev, &trust.value)
                {
                    v = v.evidence("change", diff);
                }
                if !privilege.grants.is_empty() {
                    v = v.evidence("role_permissions", privilege.summary());
                }
                out.report(v);
            }
        }
        Ok(())
    }
}

/// "The update removes the `...:sub` condition (`repo:org/app:ref:refs/heads/main`)".
fn regression_note(
    before: &crate::policy_doc::PolicyDocument,
    after: &crate::policy_doc::PolicyDocument,
) -> Option<String> {
    let subs = |d: &crate::policy_doc::PolicyDocument| -> Vec<(String, Vec<String>)> {
        d.statements()
            .filter(|s| is_web_identity_statement(s))
            .flat_map(|s| s.conditions())
            .filter(|c| c.claim().eq_ignore_ascii_case("sub") && c.is_positive_match())
            .map(|c| (c.key.clone(), c.values.clone()))
            .collect()
    };
    let (b, a) = (subs(before), subs(after));
    if b.is_empty() || b == a {
        return None;
    }
    let removed: Vec<String> = b
        .iter()
        .filter(|x| !a.contains(x))
        .map(|(k, vals)| format!("{k} ({})", vals.join(", ")))
        .collect();
    (!removed.is_empty()).then(|| {
        format!(
            "this update removes or widens the subject condition that the current trust policy has: {}",
            removed.join("; ")
        )
    })
}

struct CrossAccountTrustRule {
    meta: RuleMeta,
    trusted_accounts: Vec<String>,
}

/// Account id of an `AWS` principal: a bare id or the account field of an ARN.
fn principal_account(principal: &str) -> Option<&str> {
    let account = if principal.starts_with("arn:") {
        principal.split(':').nth(4)?
    } else {
        principal
    };
    (account.len() == 12 && account.bytes().all(|b| b.is_ascii_digit())).then_some(account)
}

impl Rule for CrossAccountTrustRule {
    fn meta(&self) -> &RuleMeta {
        &self.meta
    }

    fn evaluate(&self, inv: &Inventory, out: &mut Outcome) -> anyhow::Result<()> {
        for (r, role) in inv.iam_roles() {
            let Some(trust) = &role.trust_policy else {
                continue;
            };
            out.checked(r);
            // A plan that creates the role does not know its own account yet.
            let own = match &r.origin {
                Origin::AwsLive { account_id, .. } => Some(account_id.as_str()),
                _ => role.arn.as_deref().and_then(principal_account),
            };
            let mut external: Vec<&str> = trust
                .value
                .statements()
                .filter(|st| st.allows_action("sts:AssumeRole"))
                .filter(|st| !st.pins("sts:ExternalId") && !st.has_restricting_condition())
                .filter_map(|st| st.principal.as_ref())
                .flat_map(|p| p.of_type("AWS"))
                .filter(|p| {
                    principal_account(p).is_some_and(|a| {
                        own != Some(a) && !self.trusted_accounts.iter().any(|t| t == a)
                    })
                })
                .collect();
            external.sort_unstable();
            external.dedup();
            if external.is_empty() {
                continue;
            }
            let mut v = Violation::new(
                r,
                "iam-cross-account-trust-no-external-id",
                format!(
                    "Role '{}' can be assumed from another account ({}) without an external ID",
                    role.name,
                    external.join(", ")
                ),
            )
            .evidence("principal", external.join(", "))
            .evidence(
                "missing",
                "StringEquals sts:ExternalId (or aws:PrincipalOrgID)",
            )
            .evidence("trust_policy_source", trust.source.clone());
            if own.is_none() {
                v = v.severity(Severity::Low).evidence(
                    "note",
                    "the role's own account is not in the inputs, so this may be the same account",
                );
            }
            out.report(v);
        }
        Ok(())
    }
}

fn check_public_trust(inv: &Inventory, out: &mut Outcome) {
    for (r, role) in inv.iam_roles() {
        let Some(trust) = &role.trust_policy else {
            continue;
        };
        out.checked(r);
        for st in trust.value.statements() {
            let assume = [
                "sts:AssumeRole",
                "sts:AssumeRoleWithWebIdentity",
                "sts:AssumeRoleWithSAML",
            ]
            .iter()
            .any(|a| st.allows_action(a));
            let anyone = st.principal.as_ref().is_some_and(|p| p.is_anyone());
            if !assume || !anyone || st.has_restricting_condition() {
                continue;
            }
            let conds: Vec<String> = st.conditions().iter().map(ConditionEntry::render).collect();
            out.report(
                Violation::new(
                    r,
                    "iam-role-trust-public",
                    format!(
                        "Role '{}' trust policy lets any AWS principal in any account assume it",
                        role.name
                    ),
                )
                .evidence(
                    "principal",
                    serde_json::to_string(&st.principal).unwrap_or_default(),
                )
                .evidence(
                    "conditions",
                    if conds.is_empty() {
                        "none".into()
                    } else {
                        format!(
                            "{} (none identifies the caller's account or organisation)",
                            conds.join("; ")
                        )
                    },
                )
                .evidence("trust_policy_source", trust.source.clone()),
            );
            break;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy_doc::PolicyDocument;
    use crate::rules::testutil::*;

    fn trust(stmt: &str) -> PolicyDocument {
        PolicyDocument::parse(&format!(
            r#"{{"Version":"2012-10-17","Statement":[{stmt}]}}"#
        ))
        .unwrap()
    }

    fn gh(cond: &str) -> PolicyDocument {
        trust(&format!(
            r#"{{"Effect":"Allow","Principal":{{"Federated":"arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com"}},"Action":"sts:AssumeRoleWithWebIdentity"{cond}}}"#
        ))
    }

    fn causes_of(doc: &PolicyDocument, privileged: bool) -> Vec<&'static str> {
        analyse_web_identity(doc, &OidcSettings::default(), privileged)
            .iter()
            .map(|i| i.cause)
            .collect()
    }

    fn role(doc: PolicyDocument) -> Spec {
        Spec::IamRole(IamRole {
            name: "r".into(),
            trust_policy: Some(Sourced {
                value: doc,
                source: "test".into(),
            }),
            ..Default::default()
        })
    }

    #[test]
    fn cross_account_trust_needs_an_external_id_or_an_organisation() {
        let from = |principal: &str, condition: &str| {
            role(trust(&format!(
                r#"{{"Effect":"Allow","Principal":{{"AWS":"{principal}"}},"Action":"sts:AssumeRole"{condition}}}"#
            )))
        };
        let vendor = "arn:aws:iam::444455556666:root";
        let external_id = r#","Condition":{"StringEquals":{"sts:ExternalId":"c-91f2"}}"#;
        let organisation = r#","Condition":{"StringEquals":{"aws:PrincipalOrgID":"o-a1b2c3d4e5"}}"#;
        let absent_key_passes =
            r#","Condition":{"ForAllValues:StringEquals":{"aws:PrincipalOrgID":"o-a1b2c3d4e5"}}"#;
        let v = run(
            CROSS_ACCOUNT_RULE,
            vec![
                resource("vendor", from(vendor, "")),
                resource("bare-id", from("444455556666", "")),
                resource("for-all-values", from(vendor, absent_key_passes)),
                resource("external-id", from(vendor, external_id)),
                resource("organisation", from(vendor, organisation)),
                resource(
                    "same-account",
                    from("arn:aws:iam::123456789012:role/ci", ""),
                ),
                // The plan creates the role: its own account is unknown.
                tf_resource("planned", from(vendor, "")),
            ],
        );
        let got: Vec<_> = v
            .iter()
            .map(|v| (v.resource_id.as_str(), v.severity))
            .collect();
        assert_eq!(
            got,
            [
                ("vendor", None),
                ("bare-id", None),
                ("for-all-values", None),
                ("planned", Some(Severity::Low)),
            ]
        );
    }

    #[test]
    fn accounts_listed_as_trusted_are_not_reported() {
        let settings: Settings =
            yaml_serde::from_str("trust: {trusted_accounts: [\"444455556666\"]}").unwrap();
        let rule = rules(&settings)
            .into_iter()
            .find(|r| r.meta().id == CROSS_ACCOUNT_RULE)
            .unwrap();
        let doc = trust(
            r#"{"Effect":"Allow","Principal":{"AWS":"444455556666"},"Action":"sts:AssumeRole"}"#,
        );
        let inv = Inventory {
            resources: vec![resource("r", role(doc))],
        };
        let mut out = Outcome::default();
        rule.evaluate(&inv, &mut out).unwrap();
        assert!(out.violations.is_empty());
    }

    #[test]
    fn github_variants() {
        let aud = r#""token.actions.githubusercontent.com:aud":"sts.amazonaws.com""#;
        assert_eq!(causes_of(&gh(""), false), ["iam-oidc-trust-no-conditions"]);
        assert_eq!(
            causes_of(
                &gh(&format!(r#","Condition":{{"StringEquals":{{{aud}}}}}"#)),
                false
            ),
            ["iam-oidc-trust-missing-subject-condition"]
        );
        let with_sub = |op: &str, sub: &str| {
            gh(&format!(
                r#","Condition":{{"StringEquals":{{{aud}}},"{op}":{{"token.actions.githubusercontent.com:sub":"{sub}"}}}}"#
            ))
        };
        assert!(
            causes_of(
                &with_sub("StringEquals", "repo:acme/app:ref:refs/heads/main"),
                true
            )
            .is_empty()
        );
        assert!(causes_of(&with_sub("StringLike", "repo:acme/app:*"), true).is_empty());
        assert_eq!(
            causes_of(&with_sub("StringLike", "repo:*"), false),
            ["iam-oidc-trust-wildcard-subject"]
        );
        assert_eq!(
            causes_of(&with_sub("StringLike", "repo:acme*"), false),
            ["iam-oidc-trust-wildcard-subject"],
            "owner prefix wildcard matches acme-evil/x"
        );
        assert_eq!(
            causes_of(
                &with_sub("StringLike", "repo:*/app:ref:refs/heads/main"),
                false
            ),
            ["iam-oidc-trust-wildcard-subject"]
        );
        // Org-wide: only reported for privileged roles by default.
        assert!(causes_of(&with_sub("StringLike", "repo:acme/*:pull_request"), false).is_empty());
        assert_eq!(
            causes_of(&with_sub("StringLike", "repo:acme/*"), true),
            ["iam-oidc-trust-broad-subject"]
        );
        assert_eq!(
            causes_of(&with_sub("StringEquals", "repo:acme/*"), false),
            ["iam-oidc-trust-literal-wildcard"]
        );
        assert_eq!(
            causes_of(&with_sub("StringNotEquals", "repo:evil/x"), false),
            ["iam-oidc-trust-missing-subject-condition"]
        );
    }

    #[test]
    fn allow_list_is_configurable() {
        let doc = gh(
            r#","Condition":{"StringLike":{"token.actions.githubusercontent.com:sub":["repo:acme/*","repo:other-org/app:ref:refs/heads/dev"]}}"#,
        );
        let mut s = OidcSettings {
            allowed_subjects: vec!["repo:acme/*".into()],
            ..Default::default()
        };
        let causes: Vec<_> = analyse_web_identity(&doc, &s, true)
            .iter()
            .map(|i| i.cause)
            .collect();
        assert_eq!(causes, ["iam-oidc-trust-subject-not-allowed"]);
        s.allowed_subjects.push("repo:other-org/app:*".into());
        assert!(analyse_web_identity(&doc, &s, true).is_empty());
        s.allowed_subjects.clear();
        s.org_wide_subjects = OrgWidePolicy::Report;
        let causes: Vec<_> = analyse_web_identity(&doc, &s, false)
            .iter()
            .map(|i| i.cause)
            .collect();
        assert_eq!(causes, ["iam-oidc-trust-broad-subject"]);
    }

    #[test]
    fn other_providers() {
        let fed = |issuer: &str, cond: &str| {
            trust(&format!(
                r#"{{"Effect":"Allow","Principal":{{"Federated":"arn:aws:iam::123456789012:oidc-provider/{issuer}"}},"Action":"sts:AssumeRoleWithWebIdentity","Condition":{cond}}}"#
            ))
        };
        let irsa = "oidc.eks.eu-west-1.amazonaws.com/id/EXAMPLED539D4633E53DE1B71EXAMPLE";
        assert_eq!(
            causes_of(
                &fed(
                    irsa,
                    &format!(r#"{{"StringLike":{{"{irsa}:sub":"system:serviceaccount:*"}}}}"#)
                ),
                false
            ),
            ["iam-oidc-trust-wildcard-subject"]
        );
        assert!(causes_of(&fed(irsa, &format!(r#"{{"StringEquals":{{"{irsa}:sub":"system:serviceaccount:payments:api","{irsa}:aud":"sts.amazonaws.com"}}}}"#)), true).is_empty());
        let issues = analyse_web_identity(
            &fed(
                irsa,
                &format!(r#"{{"StringEquals":{{"{irsa}:aud":"sts.amazonaws.com"}}}}"#),
            ),
            &OidcSettings::default(),
            false,
        );
        assert_eq!(issues[0].cause, "iam-oidc-trust-missing-subject-condition");
        assert_eq!(issues[0].severity, Severity::Medium, "single-tenant issuer");

        assert_eq!(
            causes_of(
                &fed(
                    "gitlab.com",
                    r#"{"StringLike":{"gitlab.com:sub":"project_path:*:ref_type:branch:ref:main"}}"#
                ),
                false
            ),
            ["iam-oidc-trust-wildcard-subject"]
        );
        assert_eq!(
            causes_of(
                &fed(
                    "app.terraform.io",
                    r#"{"StringEquals":{"app.terraform.io:aud":"aws.workload.identity"}}"#
                ),
                false
            ),
            ["iam-oidc-trust-missing-subject-condition"]
        );
        assert_eq!(
            causes_of(
                &fed(
                    "app.terraform.io",
                    r#"{"StringLike":{"app.terraform.io:sub":"organization:*:project:*:workspace:*:run_phase:*"}}"#
                ),
                false
            ),
            ["iam-oidc-trust-wildcard-subject"]
        );
        // Condition keyed by a different issuer does not constrain this one.
        assert_eq!(
            causes_of(
                &fed(
                    "gitlab.com",
                    r#"{"StringEquals":{"token.actions.githubusercontent.com:sub":"repo:a/b:ref:refs/heads/main"}}"#
                ),
                false
            ),
            ["iam-oidc-trust-missing-subject-condition"]
        );
        let cognito = trust(
            r#"{"Effect":"Allow","Principal":{"Federated":"cognito-identity.amazonaws.com"},"Action":"sts:AssumeRoleWithWebIdentity","Condition":{"ForAnyValue:StringLike":{"cognito-identity.amazonaws.com:amr":"authenticated"}}}"#,
        );
        assert_eq!(
            causes_of(&cognito, false),
            ["iam-oidc-trust-missing-audience-condition"]
        );
    }

    #[test]
    fn unknown_federated_principal_is_inferred_from_condition_keys() {
        let doc = trust(
            r#"{"Effect":"Allow","Principal":{"Federated":"(known after apply)"},"Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringEquals":{"token.actions.githubusercontent.com:aud":"sts.amazonaws.com"}}}"#,
        );
        assert_eq!(
            causes_of(&doc, false),
            ["iam-oidc-trust-missing-subject-condition"]
        );
    }

    #[test]
    fn rule_reports_with_regression_and_public_trust() {
        let mut role = IamRole {
            name: "deploy".into(),
            trust_policy: Some(Sourced::new(
                gh(
                    r#","Condition":{"StringEquals":{"token.actions.githubusercontent.com:aud":"sts.amazonaws.com"}}"#,
                ),
                "aws_iam_role.deploy.assume_role_policy",
            )),
            previous_trust_policy: Some(gh(
                r#","Condition":{"StringEquals":{"token.actions.githubusercontent.com:aud":"sts.amazonaws.com","token.actions.githubusercontent.com:sub":"repo:acme/app:ref:refs/heads/main"}}"#,
            )),
            ..Default::default()
        };
        let v = run(
            OIDC_RULE,
            vec![tf_resource(
                "aws_iam_role.deploy",
                Spec::IamRole(role.clone()),
            )],
        );
        assert_eq!(causes(&v), ["iam-oidc-trust-missing-subject-condition"]);
        let change = v[0].evidence.iter().find(|e| e.key == "change").unwrap();
        assert!(change.value.contains("repo:acme/app:ref:refs/heads/main"));

        role.trust_policy = Some(Sourced::new(
            trust(
                r#"{"Effect":"Allow","Principal":{"AWS":"*"},"Action":"sts:AssumeRole","Condition":{"StringEquals":{"sts:ExternalId":"x"}}}"#,
            ),
            "t",
        ));
        let v = run(
            PUBLIC_TRUST_RULE,
            vec![resource("r", Spec::IamRole(role.clone()))],
        );
        assert_eq!(causes(&v), ["iam-role-trust-public"]);
        role.trust_policy = Some(Sourced::new(
            trust(
                r#"{"Effect":"Allow","Principal":{"AWS":"*"},"Action":"sts:AssumeRole","Condition":{"StringEquals":{"aws:PrincipalOrgID":"o-abc"}}}"#,
            ),
            "t",
        ));
        assert!(run(PUBLIC_TRUST_RULE, vec![resource("r", Spec::IamRole(role))]).is_empty());
    }
}

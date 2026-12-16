//! Scan settings (`guardrail scan --config guardrail.yaml`).
//!
//! ```yaml
//! oidc:
//!   # Subjects you intend to trust (globs). When set, any other trusted subject is reported.
//!   allowed_subjects:
//!     - "repo:example-org/*:pull_request"
//!     - "repo:example-org/payments-service:environment:production"
//!   # Organisation-wide subjects such as repo:example-org/* or system:serviceaccount:ns:*
//!   #   report-if-privileged (default): report when the role can write or is admin
//!   #   report: always report     allow: never report
//!   org_wide_subjects: report-if-privileged
//!   # Also report repository-wide subjects (repo:org/app:*) as low.
//!   report_repo_wide: false
//! trust:
//!   # Accounts you own; roles may trust them without sts:ExternalId.
//!   trusted_accounts: ["123456789012"]
//! context:
//!   # Raise severities when the resource is internet-facing / holds sensitive permissions.
//!   escalate: true
//! ```

use std::path::Path;

use anyhow::Context as _;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Settings {
    pub oidc: OidcSettings,
    pub trust: TrustSettings,
    pub context: ContextSettings,
}

impl Settings {
    pub fn from_file(path: &Path) -> anyhow::Result<Self> {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("reading settings {}", path.display()))?;
        yaml_serde::from_str(&text).with_context(|| format!("parsing settings {}", path.display()))
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct OidcSettings {
    pub allowed_subjects: Vec<String>,
    pub org_wide_subjects: OrgWidePolicy,
    pub report_repo_wide: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct TrustSettings {
    /// Account ids you own: roles may trust them without an external ID.
    pub trusted_accounts: Vec<String>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum OrgWidePolicy {
    Report,
    #[default]
    ReportIfPrivileged,
    Allow,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ContextSettings {
    pub escalate: bool,
}

impl Default for ContextSettings {
    fn default() -> Self {
        Self { escalate: true }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_settings() {
        let s: Settings = yaml_serde::from_str(
            "oidc:\n  allowed_subjects: [\"repo:a/*\"]\n  org_wide_subjects: report\ncontext:\n  escalate: false\n",
        )
        .unwrap();
        assert_eq!(s.oidc.org_wide_subjects, OrgWidePolicy::Report);
        assert!(!s.context.escalate);
        let d: Settings = yaml_serde::from_str("{}").unwrap();
        assert!(d.context.escalate);
        assert!(yaml_serde::from_str::<Settings>("oidc:\n  typo: 1\n").is_err());
    }
}

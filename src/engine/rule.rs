//! The [`Rule`] trait and the metadata every rule carries.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::controls::ControlRef;
use crate::model::{Inventory, Resource};

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, Default,
)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    #[default]
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub const ALL: [Severity; 5] = [
        Severity::Critical,
        Severity::High,
        Severity::Medium,
        Severity::Low,
        Severity::Info,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Severity::Info => "info",
            Severity::Low => "low",
            Severity::Medium => "medium",
            Severity::High => "high",
            Severity::Critical => "critical",
        }
    }

    /// SARIF `level`.
    pub fn sarif_level(self) -> &'static str {
        match self {
            Severity::Critical | Severity::High => "error",
            Severity::Medium => "warning",
            Severity::Low | Severity::Info => "note",
        }
    }

    /// GitHub code scanning `security-severity` (CVSS-like 0.0-10.0).
    pub fn security_severity(self) -> &'static str {
        match self {
            Severity::Critical => "9.5",
            Severity::High => "8.0",
            Severity::Medium => "5.5",
            Severity::Low => "3.0",
            Severity::Info => "0.0",
        }
    }
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.pad(self.as_str())
    }
}

#[derive(Debug, thiserror::Error)]
#[error("unknown severity `{0}` (expected info, low, medium, high or critical)")]
pub struct ParseSeverityError(String);

impl FromStr for Severity {
    type Err = ParseSeverityError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_ascii_lowercase().as_str() {
            "info" | "informational" | "note" => Ok(Severity::Info),
            "low" => Ok(Severity::Low),
            "medium" | "moderate" | "warning" => Ok(Severity::Medium),
            "high" | "error" => Ok(Severity::High),
            "critical" => Ok(Severity::Critical),
            other => Err(ParseSeverityError(other.to_string())),
        }
    }
}

/// Which kind of input a rule targets (used for filtering and documentation).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Domain {
    Aws,
    Kubernetes,
    Any,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Remediation {
    pub summary: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub terraform: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kubernetes: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase")]
pub enum RuleSource {
    Builtin,
    Rego { path: String, package: String },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuleMeta {
    pub id: String,
    pub title: String,
    pub severity: Severity,
    pub domain: Domain,
    pub rationale: String,
    pub remediation: Remediation,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub references: Vec<String>,
    pub source: RuleSource,
    /// Filled in by the engine from the control catalog.
    #[serde(default)]
    pub controls: Vec<ControlRef>,
}

impl RuleMeta {
    pub fn builtin(id: &str, title: &str, severity: Severity, domain: Domain) -> Self {
        Self {
            id: id.to_string(),
            title: title.to_string(),
            severity,
            domain,
            rationale: String::new(),
            remediation: Remediation::default(),
            references: Vec::new(),
            source: RuleSource::Builtin,
            controls: Vec::new(),
        }
    }

    pub fn rationale(mut self, text: &str) -> Self {
        self.rationale = text.trim().to_string();
        self
    }

    pub fn remediation(mut self, summary: &str) -> Self {
        self.remediation.summary = summary.trim().to_string();
        self
    }

    pub fn terraform_fix(mut self, snippet: &str) -> Self {
        self.remediation.terraform = Some(unindent(snippet));
        self
    }

    pub fn kubernetes_fix(mut self, snippet: &str) -> Self {
        self.remediation.kubernetes = Some(unindent(snippet));
        self
    }

    pub fn reference(mut self, url: &str) -> Self {
        self.references.push(url.to_string());
        self
    }
}

/// Strip the common leading indentation from a raw-string snippet.
fn unindent(s: &str) -> String {
    let lines: Vec<&str> = s.trim_matches('\n').lines().collect();
    let indent = lines
        .iter()
        .filter(|l| !l.trim().is_empty())
        .map(|l| l.len() - l.trim_start().len())
        .min()
        .unwrap_or(0);
    lines
        .iter()
        .map(|l| if l.len() >= indent { &l[indent..] } else { "" })
        .collect::<Vec<_>>()
        .join("\n")
}

/// A key/value fact supporting a finding (shown to humans and serialised into every output).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Evidence {
    pub key: String,
    pub value: String,
}

/// What a rule reports. The engine enriches it with rule metadata, controls, location and waivers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Violation {
    pub resource_id: String,
    /// Stable slug naming *why* the symptom exists (the exposure path / root cause), e.g.
    /// `s3-public-bucket-policy` vs `s3-public-acl`.
    pub cause: String,
    pub message: String,
    pub evidence: Vec<Evidence>,
    pub severity: Option<Severity>,
    /// Resource whose location to use when `resource_id` is synthetic (e.g. a namespace that
    /// has no manifest of its own).
    pub location_of: Option<String>,
}

impl Violation {
    pub fn new(resource: &Resource, cause: &str, message: impl Into<String>) -> Self {
        Self::for_id(&resource.id, cause, message)
    }

    pub fn for_id(resource_id: &str, cause: &str, message: impl Into<String>) -> Self {
        Self {
            resource_id: resource_id.to_string(),
            cause: cause.to_string(),
            message: message.into(),
            evidence: Vec::new(),
            severity: None,
            location_of: None,
        }
    }

    pub fn evidence(mut self, key: &str, value: impl Into<String>) -> Self {
        self.evidence.push(Evidence {
            key: key.to_string(),
            value: value.into(),
        });
        self
    }

    pub fn severity(mut self, severity: Severity) -> Self {
        self.severity = Some(severity);
        self
    }

    pub fn located_at(mut self, resource_id: &str) -> Self {
        self.location_of = Some(resource_id.to_string());
        self
    }
}

/// Accumulates what a rule looked at and what it found.
#[derive(Debug, Default)]
pub struct Outcome {
    /// Resource ids the rule evaluated (pass or fail). Drives JUnit test cases and the
    /// pass / not-tested distinction in the evidence report.
    pub evaluated: Vec<String>,
    pub violations: Vec<Violation>,
}

impl Outcome {
    pub fn checked(&mut self, resource: &Resource) {
        self.checked_id(&resource.id);
    }

    pub fn checked_id(&mut self, id: &str) {
        if !self.evaluated.iter().any(|e| e == id) {
            self.evaluated.push(id.to_string());
        }
    }

    pub fn report(&mut self, violation: Violation) {
        self.checked_id(&violation.resource_id.clone());
        self.violations.push(violation);
    }
}

/// A policy. Implement this to add a built-in rule; users who prefer not to write Rust can drop
/// a Rego file in a policy directory instead (see [`crate::rego`]).
pub trait Rule: Send + Sync {
    fn meta(&self) -> &RuleMeta;

    fn evaluate(&self, inventory: &Inventory, out: &mut Outcome) -> anyhow::Result<()>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn severity_ordering_and_parsing() {
        assert!(Severity::Critical > Severity::High);
        assert!(Severity::Low > Severity::Info);
        assert_eq!("HIGH".parse::<Severity>().unwrap(), Severity::High);
        assert!("urgent".parse::<Severity>().is_err());
    }

    #[test]
    fn unindents_snippets() {
        assert_eq!(unindent("\n    a {\n      b\n    }\n"), "a {\n  b\n}");
    }
}

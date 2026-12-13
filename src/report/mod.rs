//! Scan results and their renderings (terminal, JSON, SARIF, JUnit, compliance evidence).

pub mod evidence;
pub mod junit;
pub mod sarif;
pub mod terminal;

use std::collections::BTreeMap;
use std::fmt;
use std::str::FromStr;

use chrono::{DateTime, NaiveDate, Utc};
use serde::Serialize;

use crate::controls::ControlRef;
use crate::engine::{Evidence, Remediation, RuleMeta, Severity};
use crate::input::InputFile;
use crate::model::Location;
use crate::waiver::WaiverRecord;

pub const TOOL_NAME: &str = "guardrail";
pub const INFORMATION_URI: &str = "https://github.com/sahnomer/guardrail";

#[derive(Debug, Clone, Serialize)]
pub struct ToolInfo {
    pub name: String,
    pub version: String,
}

impl ToolInfo {
    pub fn current() -> Self {
        Self {
            name: TOOL_NAME.to_string(),
            version: env!("CARGO_PKG_VERSION").to_string(),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Finding {
    pub rule_id: String,
    pub title: String,
    /// Effective severity (after the exposure-context layer); drives exit codes and sorting.
    pub severity: Severity,
    /// Severity the rule assigned before context was applied.
    pub base_severity: Severity,
    /// Why the effective severity differs from (or was kept at) the base severity.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub severity_reason: Option<String>,
    pub resource_id: String,
    pub resource_type: String,
    /// `terraform`, `kubernetes` or `aws`.
    pub origin: String,
    pub location: Location,
    /// Root cause / exposure path slug (e.g. `s3-public-bucket-policy`).
    pub cause: String,
    /// Other slugs this cause answers to (renamed spellings, broader categories); see
    /// [`crate::causes`].
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub cause_aliases: Vec<String>,
    pub message: String,
    pub evidence: Vec<Evidence>,
    pub remediation: Remediation,
    pub controls: Vec<ControlRef>,
    /// Stable across runs for the same rule + resource + cause (SARIF partialFingerprints).
    pub fingerprint: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub waiver: Option<WaiverState>,
}

impl Finding {
    /// Active = counts toward the exit code (not covered by a valid waiver).
    pub fn is_active(&self) -> bool {
        !matches!(&self.waiver, Some(w) if !w.expired)
    }

    /// Does this finding's cause match `expected` exactly, by alias or by a broader category?
    pub fn cause_matches(&self, expected: &str) -> bool {
        self.cause.eq_ignore_ascii_case(expected)
            || self
                .cause_aliases
                .iter()
                .any(|a| a.eq_ignore_ascii_case(expected))
    }

    pub fn evidence_value(&self, key: &str) -> Option<&str> {
        self.evidence
            .iter()
            .find(|e| e.key == key)
            .map(|e| e.value.as_str())
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct WaiverState {
    pub waiver: String,
    pub justification: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub approved_by: Option<String>,
    pub expires: NaiveDate,
    pub expired: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum CheckStatus {
    Pass,
    Fail,
    Waived,
}

/// One (rule, resource) evaluation. Passing checks are evidence too.
#[derive(Debug, Clone, Serialize)]
pub struct CheckResult {
    pub rule_id: String,
    pub resource_id: String,
    pub status: CheckStatus,
}

#[derive(Debug, Clone, Serialize)]
pub struct FrameworkInfo {
    pub name: String,
    pub version: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct Report {
    pub tool: ToolInfo,
    pub generated_at: DateTime<Utc>,
    /// SHA-256 over every input file's path and content hash.
    pub input_hash: String,
    pub inputs: Vec<InputFile>,
    pub resource_count: usize,
    pub rules: Vec<RuleMeta>,
    pub findings: Vec<Finding>,
    pub results: Vec<CheckResult>,
    pub waivers: Vec<WaiverRecord>,
    pub warnings: Vec<String>,
    pub frameworks: BTreeMap<String, FrameworkInfo>,
    pub control_disclaimer: String,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct Summary {
    pub findings: usize,
    pub active: usize,
    pub waived: usize,
    pub by_severity: BTreeMap<Severity, usize>,
    pub checks_passed: usize,
    pub checks_failed: usize,
}

impl Report {
    pub fn summary(&self) -> Summary {
        let mut s = Summary {
            findings: self.findings.len(),
            ..Default::default()
        };
        for f in &self.findings {
            if f.is_active() {
                s.active += 1;
                *s.by_severity.entry(f.severity).or_default() += 1;
            } else {
                s.waived += 1;
            }
        }
        s.checks_passed = self
            .results
            .iter()
            .filter(|r| r.status == CheckStatus::Pass)
            .count();
        s.checks_failed = self
            .results
            .iter()
            .filter(|r| r.status == CheckStatus::Fail)
            .count();
        s
    }

    pub fn active_findings(&self) -> impl Iterator<Item = &Finding> {
        self.findings.iter().filter(|f| f.is_active())
    }

    /// Active findings at or above `threshold`.
    pub fn failing(&self, threshold: FailOn) -> usize {
        match threshold.0 {
            None => 0,
            Some(min) => self.active_findings().filter(|f| f.severity >= min).count(),
        }
    }

    pub fn rule(&self, id: &str) -> Option<&RuleMeta> {
        self.rules.iter().find(|r| r.id == id)
    }

    pub fn to_json(&self) -> serde_json::Result<String> {
        #[derive(Serialize)]
        struct WithSummary<'a> {
            summary: Summary,
            #[serde(flatten)]
            report: &'a Report,
        }
        serde_json::to_string_pretty(&WithSummary {
            summary: self.summary(),
            report: self,
        })
    }
}

/// `--fail-on` threshold; `none` never fails on findings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FailOn(pub Option<Severity>);

impl FromStr for FailOn {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if s.eq_ignore_ascii_case("none") || s.eq_ignore_ascii_case("never") {
            return Ok(FailOn(None));
        }
        s.parse::<Severity>()
            .map(|sev| FailOn(Some(sev)))
            .map_err(|e| e.to_string())
    }
}

impl fmt::Display for FailOn {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            Some(s) => write!(f, "{s}"),
            None => f.write_str("none"),
        }
    }
}

/// Output formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum Format {
    Terminal,
    Json,
    Sarif,
    Junit,
    /// Markdown compliance evidence report.
    Evidence,
}

impl Report {
    pub fn render(&self, format: Format, color: bool) -> anyhow::Result<String> {
        Ok(match format {
            Format::Terminal => terminal::render(self, color),
            Format::Json => self.to_json()?,
            Format::Sarif => sarif::render(self)?,
            Format::Junit => junit::render(self),
            Format::Evidence => evidence::render(self),
        })
    }
}

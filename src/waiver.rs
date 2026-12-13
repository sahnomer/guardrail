//! Waivers (a.k.a. exceptions): time-boxed, justified acceptance of a specific finding.
//!
//! ```yaml
//! waivers:
//!   - rule: aws-s3-public-bucket
//!     resource: aws_s3_bucket.public_site      # glob, default "*"
//!     justification: Static marketing site, public by design (RISK-142)
//!     approved_by: security@example.com
//!     expires: 2027-03-31
//! ```
//!
//! An expired waiver no longer suppresses anything **and** raises a `waiver-expired` finding, so
//! CI fails until someone renews or removes it. Exceptions must not silently become permanent.

use std::path::Path;

use anyhow::{Context, bail};
use chrono::NaiveDate;
use serde::{Deserialize, Serialize};

use crate::util::wildcard_match;

#[derive(Debug, Clone, Default, Deserialize)]
pub struct WaiverFile {
    #[serde(default)]
    pub waivers: Vec<Waiver>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Waiver {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    /// Rule id or glob.
    pub rule: String,
    /// Resource id or glob.
    #[serde(default = "any")]
    pub resource: String,
    pub justification: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approved_by: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ticket: Option<String>,
    pub expires: NaiveDate,
}

fn any() -> String {
    "*".to_string()
}

impl Waiver {
    pub fn matches(&self, rule_id: &str, resource_id: &str) -> bool {
        wildcard_match(&self.rule, rule_id) && wildcard_match(&self.resource, resource_id)
    }

    /// A waiver is valid through the end of its `expires` day.
    pub fn is_expired(&self, today: NaiveDate) -> bool {
        today > self.expires
    }

    pub fn label(&self) -> String {
        self.id
            .clone()
            .unwrap_or_else(|| format!("{}:{}", self.rule, self.resource))
    }
}

/// Load and validate a waivers file.
pub fn load(path: &Path) -> anyhow::Result<Vec<Waiver>> {
    let text =
        std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    parse(&text).with_context(|| format!("parsing waivers file {}", path.display()))
}

pub fn parse(text: &str) -> anyhow::Result<Vec<Waiver>> {
    let file: WaiverFile = yaml_serde::from_str(text)?;
    for (i, w) in file.waivers.iter().enumerate() {
        if w.justification.trim().len() < 10 {
            bail!(
                "waiver #{} ({}) needs a real justification (at least 10 characters)",
                i + 1,
                w.label()
            );
        }
        if w.rule.trim().is_empty() {
            bail!("waiver #{} has an empty `rule`", i + 1);
        }
    }
    Ok(file.waivers)
}

/// How a waiver was used during a scan; reported in every output.
#[derive(Debug, Clone, Serialize)]
pub struct WaiverRecord {
    #[serde(flatten)]
    pub waiver: Waiver,
    pub status: WaiverStatus,
    /// Number of findings this waiver suppressed (or would have, if expired).
    pub matched: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum WaiverStatus {
    Active,
    Expired,
    Unused,
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = r#"
waivers:
  - rule: aws-s3-public-bucket
    resource: aws_s3_bucket.public_site
    justification: Static marketing site, public by design (RISK-142)
    approved_by: security@example.com
    expires: 2027-03-31
  - rule: "k8s-*"
    justification: Legacy namespace scheduled for decommission
    expires: 2026-01-01
"#;

    #[test]
    fn parses_and_matches() {
        let w = parse(SAMPLE).unwrap();
        assert_eq!(w.len(), 2);
        assert!(w[0].matches("aws-s3-public-bucket", "aws_s3_bucket.public_site"));
        assert!(!w[0].matches("aws-s3-public-bucket", "aws_s3_bucket.other"));
        assert_eq!(w[1].resource, "*");
        assert!(w[1].matches("k8s-image-latest", "Deployment/default/web"));
    }

    #[test]
    fn expiry_is_inclusive_of_the_last_day() {
        let w = &parse(SAMPLE).unwrap()[0];
        assert!(!w.is_expired(NaiveDate::from_ymd_opt(2027, 3, 31).unwrap()));
        assert!(w.is_expired(NaiveDate::from_ymd_opt(2027, 4, 1).unwrap()));
    }

    #[test]
    fn rejects_empty_justification() {
        let err = parse("waivers:\n  - rule: x\n    justification: ok\n    expires: 2027-01-01\n")
            .unwrap_err();
        assert!(err.to_string().contains("justification"));
    }
}

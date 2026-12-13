//! Markdown compliance evidence report, grouped by framework and control.
//!
//! This is the artefact an auditor asks for: which controls were tested, against which inputs
//! (identified by content hash), with which result, when, by which tool version, and which
//! exceptions were in force.

use std::collections::BTreeMap;
use std::fmt::Write;

use super::{CheckResult, CheckStatus, Report};
use crate::controls::ControlRef;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ControlStatus {
    Fail,
    PassWithExceptions,
    Pass,
    NotTested,
}

impl ControlStatus {
    pub fn label(self) -> &'static str {
        match self {
            ControlStatus::Fail => "FAIL",
            ControlStatus::PassWithExceptions => "PASS (with exceptions)",
            ControlStatus::Pass => "PASS",
            ControlStatus::NotTested => "NOT TESTED",
        }
    }
}

/// Results for one control, aggregated across every rule mapped to it.
#[derive(Debug, Clone)]
pub struct ControlEvidence<'a> {
    pub control: ControlRef,
    pub rules: Vec<&'a str>,
    pub results: Vec<&'a CheckResult>,
}

impl ControlEvidence<'_> {
    pub fn status(&self) -> ControlStatus {
        if self.results.is_empty() {
            ControlStatus::NotTested
        } else if self.results.iter().any(|r| r.status == CheckStatus::Fail) {
            ControlStatus::Fail
        } else if self.results.iter().any(|r| r.status == CheckStatus::Waived) {
            ControlStatus::PassWithExceptions
        } else {
            ControlStatus::Pass
        }
    }
}

/// framework id -> control id -> evidence
pub fn collect(report: &Report) -> BTreeMap<String, BTreeMap<String, ControlEvidence<'_>>> {
    let mut out: BTreeMap<String, BTreeMap<String, ControlEvidence<'_>>> = BTreeMap::new();
    for rule in &report.rules {
        for c in &rule.controls {
            let entry = out
                .entry(c.framework.clone())
                .or_default()
                .entry(c.id.clone())
                .or_insert_with(|| ControlEvidence {
                    control: c.clone(),
                    rules: Vec::new(),
                    results: Vec::new(),
                });
            entry.rules.push(&rule.id);
            entry
                .results
                .extend(report.results.iter().filter(|r| r.rule_id == rule.id));
        }
    }
    out
}

pub fn render(report: &Report) -> String {
    let mut md = String::new();
    let evidence = collect(report);
    let summary = report.summary();
    let failing_controls: usize = evidence
        .values()
        .flat_map(|m| m.values())
        .filter(|c| c.status() == ControlStatus::Fail)
        .count();

    let _ = writeln!(md, "# Compliance Evidence Report\n");
    let _ = writeln!(md, "| Field | Value |\n|---|---|");
    let _ = writeln!(
        md,
        "| Generated (UTC) | {} |",
        report
            .generated_at
            .to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
    );
    let _ = writeln!(
        md,
        "| Tool | {} {} |",
        report.tool.name, report.tool.version
    );
    let _ = writeln!(md, "| Input hash (SHA-256) | `{}` |", report.input_hash);
    let _ = writeln!(md, "| Resources evaluated | {} |", report.resource_count);
    let _ = writeln!(md, "| Rules evaluated | {} |", report.rules.len());
    let _ = writeln!(
        md,
        "| Checks | {} passed, {} failed, {} waived |",
        summary.checks_passed,
        summary.checks_failed,
        report.results.len() - summary.checks_passed - summary.checks_failed
    );
    let _ = writeln!(
        md,
        "| Overall result | **{}** |\n",
        if failing_controls == 0 {
            "PASS".to_string()
        } else {
            format!("FAIL ({failing_controls} control(s) failing)")
        }
    );
    if !report.control_disclaimer.is_empty() {
        let _ = writeln!(md, "> **Note:** {}\n", report.control_disclaimer.trim());
    }

    let _ = writeln!(md, "## Inputs\n");
    let _ = writeln!(
        md,
        "| File | Kind | SHA-256 | Resources |\n|---|---|---|---|"
    );
    for i in &report.inputs {
        let _ = writeln!(
            md,
            "| `{}` | {} | `{}` | {} |",
            i.path, i.kind, i.sha256, i.resources
        );
    }
    md.push('\n');

    let _ = writeln!(md, "## Summary by framework\n");
    let _ = writeln!(
        md,
        "| Framework | Pass | Pass (exceptions) | Fail | Not tested |\n|---|---|---|---|---|"
    );
    for (fw, controls) in &evidence {
        let count = |s: ControlStatus| controls.values().filter(|c| c.status() == s).count();
        let _ = writeln!(
            md,
            "| {} | {} | {} | {} | {} |",
            framework_label(report, fw),
            count(ControlStatus::Pass),
            count(ControlStatus::PassWithExceptions),
            count(ControlStatus::Fail),
            count(ControlStatus::NotTested)
        );
    }
    md.push('\n');

    for (fw, controls) in &evidence {
        let _ = writeln!(md, "## {}\n", framework_label(report, fw));
        let mut sorted: Vec<&ControlEvidence<'_>> = controls.values().collect();
        sorted.sort_by(|a, b| natural_cmp(&a.control.id, &b.control.id));
        for c in sorted {
            let _ = writeln!(
                md,
                "### {} {} — {}\n",
                c.control.id,
                c.control.title,
                c.status().label()
            );
            let _ = writeln!(
                md,
                "Tested by: {}\n",
                c.rules
                    .iter()
                    .map(|r| format!("`{r}`"))
                    .collect::<Vec<_>>()
                    .join(", ")
            );
            if c.results.is_empty() {
                let _ = writeln!(
                    md,
                    "_No in-scope resources were present in the inputs; this control was not tested._\n"
                );
                continue;
            }
            let _ = writeln!(
                md,
                "| Resource | Rule | Result | Detail |\n|---|---|---|---|"
            );
            for r in &c.results {
                let detail = detail_for(report, r);
                let _ = writeln!(
                    md,
                    "| `{}` | `{}` | {} | {} |",
                    r.resource_id,
                    r.rule_id,
                    match r.status {
                        CheckStatus::Pass => "pass",
                        CheckStatus::Fail => "**fail**",
                        CheckStatus::Waived => "waived",
                    },
                    cell(&detail)
                );
            }
            md.push('\n');
        }
    }

    let _ = writeln!(md, "## Waivers in force\n");
    if report.waivers.is_empty() {
        let _ = writeln!(md, "_No waivers were supplied._\n");
    } else {
        let _ = writeln!(
            md,
            "| Waiver | Rule | Resource | Status | Matched | Expires | Approved by | Justification |\n|---|---|---|---|---|---|---|---|"
        );
        for w in &report.waivers {
            let _ = writeln!(
                md,
                "| {} | `{}` | `{}` | {:?} | {} | {} | {} | {} |",
                w.waiver.label(),
                w.waiver.rule,
                w.waiver.resource,
                w.status,
                w.matched,
                w.waiver.expires,
                w.waiver.approved_by.as_deref().unwrap_or("-"),
                cell(&w.waiver.justification)
            );
        }
        md.push('\n');
    }

    let _ = writeln!(md, "## Reproducibility\n");
    let _ = writeln!(
        md,
        "Re-running `{} {}` against inputs with the same SHA-256 digests reproduces these results. \
         The input hash covers every file path and content hash listed above.",
        report.tool.name, report.tool.version
    );
    md
}

fn framework_label(report: &Report, fw: &str) -> String {
    match report.frameworks.get(fw) {
        Some(f) if !f.version.is_empty() => format!("{} {}", f.name, f.version),
        Some(f) => f.name.clone(),
        None => fw.to_string(),
    }
}

fn detail_for(report: &Report, r: &CheckResult) -> String {
    let findings: Vec<_> = report
        .findings
        .iter()
        .filter(|f| f.rule_id == r.rule_id && f.resource_id == r.resource_id)
        .collect();
    match r.status {
        CheckStatus::Pass => String::new(),
        CheckStatus::Fail => findings
            .iter()
            .filter(|f| f.is_active())
            .map(|f| format!("{} `{}`: {}", f.severity, f.cause, f.message))
            .collect::<Vec<_>>()
            .join("<br>"),
        CheckStatus::Waived => findings
            .iter()
            .filter_map(|f| f.waiver.as_ref().map(|w| (f, w)))
            .map(|(f, w)| {
                format!(
                    "`{}` waived until {} ({}): {}",
                    f.cause, w.expires, w.waiver, w.justification
                )
            })
            .collect::<Vec<_>>()
            .join("<br>"),
    }
}

/// Make text safe inside a markdown table cell.
fn cell(s: &str) -> String {
    s.replace('|', "\\|").replace('\n', " ")
}

/// Order "1.10" after "1.4" and "A.8.20" after "A.8.3".
fn natural_cmp(a: &str, b: &str) -> std::cmp::Ordering {
    let key = |s: &str| -> Vec<(u64, String)> {
        s.split('.')
            .map(|p| {
                let digits: String = p.chars().filter(char::is_ascii_digit).collect();
                (digits.parse().unwrap_or(0), p.to_string())
            })
            .collect()
    };
    key(a).cmp(&key(b))
}

#[cfg(test)]
mod tests {
    use super::natural_cmp;
    use std::cmp::Ordering;

    #[test]
    fn natural_ordering() {
        assert_eq!(natural_cmp("1.4", "1.10"), Ordering::Less);
        assert_eq!(natural_cmp("A.8.3", "A.8.20"), Ordering::Less);
        assert_eq!(natural_cmp("CC6.1", "CC6.6"), Ordering::Less);
    }
}

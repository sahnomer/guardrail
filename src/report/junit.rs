//! JUnit XML output: one `<testsuite>` per rule, one `<testcase>` per evaluated resource.
//! Waived findings are reported as `<skipped>` so CI dashboards show them without failing.

use std::collections::BTreeMap;
use std::fmt::Write;

use super::{CheckStatus, Report};

pub fn render(report: &Report) -> String {
    let mut by_rule: BTreeMap<&str, Vec<&super::CheckResult>> = BTreeMap::new();
    for r in &report.results {
        by_rule.entry(r.rule_id.as_str()).or_default().push(r);
    }

    let total = report.results.len();
    let failures = report
        .results
        .iter()
        .filter(|r| r.status == CheckStatus::Fail)
        .count();
    let skipped = report
        .results
        .iter()
        .filter(|r| r.status == CheckStatus::Waived)
        .count();

    let mut out = String::from("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
    let _ = writeln!(
        out,
        "<testsuites name=\"guardrail\" tests=\"{total}\" failures=\"{failures}\" skipped=\"{skipped}\" errors=\"0\" timestamp=\"{}\">",
        report.generated_at.format("%Y-%m-%dT%H:%M:%S")
    );
    for (rule_id, results) in by_rule {
        let title = report.rule(rule_id).map(|r| r.title.as_str()).unwrap_or("");
        let fails = results
            .iter()
            .filter(|r| r.status == CheckStatus::Fail)
            .count();
        let skips = results
            .iter()
            .filter(|r| r.status == CheckStatus::Waived)
            .count();
        let _ = writeln!(
            out,
            "  <testsuite name=\"{}\" tests=\"{}\" failures=\"{fails}\" skipped=\"{skips}\" errors=\"0\">",
            esc(&format!("{rule_id}: {title}")),
            results.len()
        );
        for r in results {
            let findings: Vec<_> = report
                .findings
                .iter()
                .filter(|f| f.rule_id == r.rule_id && f.resource_id == r.resource_id)
                .collect();
            let file = findings
                .first()
                .map(|f| f.location.file.as_str())
                .unwrap_or("");
            let _ = write!(
                out,
                "    <testcase classname=\"{}\" name=\"{}\"{}",
                esc(rule_id),
                esc(&r.resource_id),
                if file.is_empty() {
                    String::new()
                } else {
                    format!(" file=\"{}\"", esc(file))
                }
            );
            match r.status {
                CheckStatus::Pass => out.push_str("/>\n"),
                CheckStatus::Waived => {
                    let why = findings
                        .iter()
                        .find_map(|f| f.waiver.as_ref())
                        .map(|w| format!("waived until {}: {}", w.expires, w.justification))
                        .unwrap_or_else(|| "waived".into());
                    let _ = writeln!(
                        out,
                        ">\n      <skipped message=\"{}\"/>\n    </testcase>",
                        esc(&why)
                    );
                }
                CheckStatus::Fail => {
                    out.push_str(">\n");
                    for f in findings.iter().filter(|f| f.is_active()) {
                        let mut body = format!("cause: {}\n{}\n", f.cause, f.message);
                        for e in &f.evidence {
                            let _ = writeln!(body, "{}: {}", e.key, e.value);
                        }
                        let _ = writeln!(body, "fix: {}", f.remediation.summary);
                        let _ = writeln!(
                            out,
                            "      <failure type=\"{}\" message=\"{}\">{}</failure>",
                            f.severity,
                            esc(&format!("[{}] {}", f.cause, f.message)),
                            esc(&body)
                        );
                    }
                    out.push_str("    </testcase>\n");
                }
            }
        }
        out.push_str("  </testsuite>\n");
    }
    out.push_str("</testsuites>\n");
    out
}

/// Escape text for XML attribute and element content.
fn esc(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => o.push_str("&amp;"),
            '<' => o.push_str("&lt;"),
            '>' => o.push_str("&gt;"),
            '"' => o.push_str("&quot;"),
            '\'' => o.push_str("&apos;"),
            '\n' => o.push_str("&#10;"),
            c if (c as u32) < 0x20 && c != '\t' => {}
            c => o.push(c),
        }
    }
    o
}

#[cfg(test)]
mod tests {
    use super::esc;

    #[test]
    fn escapes_xml() {
        assert_eq!(esc("a<b & \"c\""), "a&lt;b &amp; &quot;c&quot;");
        assert_eq!(esc("bell\u{7}"), "bell");
    }
}

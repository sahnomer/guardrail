//! Human-readable terminal output.

use std::fmt::Write;

use super::{Finding, Report};
use crate::engine::Severity;

struct Palette {
    on: bool,
}

impl Palette {
    fn paint(&self, code: &str, s: &str) -> String {
        if self.on {
            format!("\x1b[{code}m{s}\x1b[0m")
        } else {
            s.to_string()
        }
    }

    fn severity(&self, sev: Severity) -> String {
        let label = format!("{:<8}", sev.as_str().to_uppercase());
        let code = match sev {
            Severity::Critical => "1;35",
            Severity::High => "1;31",
            Severity::Medium => "33",
            Severity::Low => "36",
            Severity::Info => "2",
        };
        self.paint(code, &label)
    }

    fn dim(&self, s: &str) -> String {
        self.paint("2", s)
    }

    fn bold(&self, s: &str) -> String {
        self.paint("1", s)
    }
}

pub fn render(report: &Report, color: bool) -> String {
    let p = Palette { on: color };
    let mut out = String::new();
    let summary = report.summary();

    let _ = writeln!(
        out,
        "{} {} — {} resources from {} input(s), {} rules",
        p.bold(&report.tool.name),
        report.tool.version,
        report.resource_count,
        report.inputs.len(),
        report.rules.len()
    );
    for input in &report.inputs {
        let _ = writeln!(
            out,
            "  {} {} ({} resources)",
            p.dim(&format!("[{}]", input.kind)),
            input.path,
            input.resources
        );
    }
    out.push('\n');

    if report.findings.is_empty() {
        let _ = writeln!(out, "{}", p.paint("32", "No findings."));
    }

    for f in &report.findings {
        write_finding(&mut out, &p, f);
    }

    for w in &report.warnings {
        let _ = writeln!(out, "{} {w}", p.paint("33", "warning:"));
    }
    if !report.warnings.is_empty() {
        out.push('\n');
    }

    let counts: Vec<String> = Severity::ALL
        .iter()
        .filter_map(|s| {
            summary
                .by_severity
                .get(s)
                .map(|n| format!("{n} {}", s.as_str()))
        })
        .collect();
    let _ = writeln!(
        out,
        "{} {} active finding(s){}{}; {} check(s) passed, {} failed",
        p.bold("Summary:"),
        summary.active,
        if counts.is_empty() {
            String::new()
        } else {
            format!(" ({})", counts.join(", "))
        },
        if summary.waived > 0 {
            format!(", {} waived", summary.waived)
        } else {
            String::new()
        },
        summary.checks_passed,
        summary.checks_failed,
    );
    out
}

fn write_finding(out: &mut String, p: &Palette, f: &Finding) {
    let waived = match &f.waiver {
        Some(w) if !w.expired => p.paint("32", &format!(" [waived until {}]", w.expires)),
        Some(w) => p.paint("31", &format!(" [waiver EXPIRED {}]", w.expires)),
        None => String::new(),
    };
    let _ = writeln!(
        out,
        "{} {} {}{}",
        p.severity(f.severity),
        p.bold(&f.rule_id),
        f.title,
        waived
    );
    let loc = match f.location.line {
        Some(line) => format!("{}:{line}", f.location.file),
        None => f.location.file.clone(),
    };
    let _ = writeln!(
        out,
        "         {} {}  {}",
        p.dim("resource:"),
        f.resource_id,
        p.dim(&loc)
    );
    if f.cause_aliases.is_empty() {
        let _ = writeln!(out, "         {} {}", p.dim("cause:   "), f.cause);
    } else {
        let _ = writeln!(
            out,
            "         {} {} {}",
            p.dim("cause:   "),
            f.cause,
            p.dim(&format!("(also: {})", f.cause_aliases.join(", ")))
        );
    }
    if let Some(reason) = &f.severity_reason {
        let label = if f.severity == f.base_severity {
            format!("{} (base)", f.severity.as_str())
        } else {
            format!("{} -> {}", f.base_severity.as_str(), f.severity.as_str())
        };
        let _ = writeln!(out, "         {} {label}: {reason}", p.dim("severity:"));
    }
    let _ = writeln!(out, "         {}", f.message);
    for e in &f.evidence {
        let _ = writeln!(
            out,
            "           {} {}",
            p.dim(&format!("{}:", e.key)),
            e.value
        );
    }
    if !f.remediation.summary.is_empty() {
        let _ = writeln!(out, "         {} {}", p.dim("fix:"), f.remediation.summary);
    }
    if !f.controls.is_empty() {
        let controls: Vec<String> = f
            .controls
            .iter()
            .map(|c| format!("{} {}", c.framework, c.id))
            .collect();
        let _ = writeln!(
            out,
            "         {} {}",
            p.dim("controls:"),
            controls.join(", ")
        );
    }
    out.push('\n');
}

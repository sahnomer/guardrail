//! Command-line interface.

use std::io::{IsTerminal, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use anyhow::{Context, bail};
use chrono::{DateTime, Utc};
use clap::{Parser, Subcommand, ValueEnum};

use guardrail::report::{FailOn, Format};
use guardrail::{ScanOptions, build_engine, scan};

/// Exit codes (stable, documented in the README).
const EXIT_OK: u8 = 0;
const EXIT_FINDINGS: u8 = 1;
const EXIT_ERROR: u8 = 2;

#[derive(Parser)]
#[command(
    name = "guardrail",
    version,
    about = "Policy-as-code for Terraform plans, Kubernetes manifests and live AWS posture, with compliance evidence"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Scan inputs and report findings.
    Scan(Box<ScanArgs>),
    /// List rules with severities and control mappings.
    Rules {
        #[arg(long, value_enum, default_value_t = ListFormat::Table)]
        format: ListFormat,
        /// Also load Rego policies from these paths.
        #[arg(short = 'p', long = "policy")]
        policy: Vec<PathBuf>,
    },
    /// List root-cause (`cause`) slugs with their aliases and broader categories.
    Causes {
        #[arg(long, value_enum, default_value_t = ListFormat::Table)]
        format: ListFormat,
    },
    /// Show rationale, remediation snippet and control mappings for one rule.
    Explain {
        rule_id: String,
        #[arg(short = 'p', long = "policy")]
        policy: Vec<PathBuf>,
    },
}

#[derive(Clone, Copy, ValueEnum)]
enum ListFormat {
    Table,
    Json,
}

#[derive(clap::Args)]
struct ScanArgs {
    /// Files or directories: `terraform show -json` output, Kubernetes/Helm/Kustomize YAML, aws.json.
    #[arg(required_unless_present = "aws_fixture")]
    paths: Vec<PathBuf>,
    /// AWS posture snapshot (aws.json) to evaluate as live posture.
    #[arg(long)]
    aws_fixture: Vec<PathBuf>,
    /// Rego policy file or directory (repeatable).
    #[arg(short = 'p', long = "policy")]
    policy: Vec<PathBuf>,
    /// Waivers file (YAML) with justification and expiry per exception.
    #[arg(short, long)]
    waivers: Option<PathBuf>,
    /// Extra control-mapping catalog layered over the built-in one.
    #[arg(long)]
    controls: Option<PathBuf>,
    /// Settings file (YAML): OIDC subject allow-list, org-wide subject policy, context escalation.
    #[arg(long)]
    config: Option<PathBuf>,
    /// Report base severities only (disable the exposure-context escalation layer).
    #[arg(long)]
    no_context: bool,
    /// Disable built-in rules (run only Rego policies).
    #[arg(long)]
    no_builtin: bool,
    /// Only run these rule ids (comma-separated, globs allowed).
    #[arg(long, value_delimiter = ',')]
    only: Vec<String>,
    /// Skip these rule ids (comma-separated, globs allowed).
    #[arg(long, value_delimiter = ',')]
    skip: Vec<String>,
    /// Output format for stdout (or --output).
    #[arg(short, long, value_enum, default_value_t = Format::Terminal)]
    format: Format,
    /// Write the --format output to a file instead of stdout.
    #[arg(short, long)]
    output: Option<PathBuf>,
    /// Additional reports as FORMAT=PATH, e.g. --report sarif=guardrail.sarif (repeatable).
    #[arg(long = "report", value_parser = parse_report)]
    reports: Vec<(Format, PathBuf)>,
    /// Exit 1 when an unwaived finding has at least this severity (info|low|medium|high|critical|none).
    #[arg(long, default_value = "high")]
    fail_on: FailOn,
    /// Disable ANSI colours.
    #[arg(long)]
    no_color: bool,
    /// Override the evaluation time (RFC 3339); waiver expiry and evidence timestamps use it.
    #[arg(long, hide = true)]
    now: Option<DateTime<Utc>>,
}

fn parse_report(s: &str) -> Result<(Format, PathBuf), String> {
    let (fmt, path) = s
        .split_once('=')
        .ok_or_else(|| "expected FORMAT=PATH".to_string())?;
    let fmt = Format::from_str(fmt, true).map_err(|e| format!("unknown format `{fmt}`: {e}"))?;
    Ok((fmt, PathBuf::from(path)))
}

pub fn run() -> ExitCode {
    let cli = Cli::parse();
    match dispatch(cli) {
        Ok(code) => ExitCode::from(code),
        Err(e) => {
            eprintln!("error: {e:#}");
            ExitCode::from(EXIT_ERROR)
        }
    }
}

fn dispatch(cli: Cli) -> anyhow::Result<u8> {
    match cli.command {
        Command::Scan(args) => run_scan(*args),
        Command::Rules { format, policy } => {
            let engine = build_engine(&ScanOptions {
                policy_paths: policy,
                ..Default::default()
            })?;
            let rules = engine.rules();
            match format {
                ListFormat::Json => println!("{}", serde_json::to_string_pretty(&rules)?),
                ListFormat::Table => {
                    println!("{:<30} {:<9} {:<9} TITLE", "ID", "SEVERITY", "SOURCE");
                    for r in rules {
                        let source = match r.source {
                            guardrail::engine::RuleSource::Builtin => "builtin",
                            guardrail::engine::RuleSource::Rego { .. } => "rego",
                        };
                        println!("{:<30} {:<9} {:<9} {}", r.id, r.severity, source, r.title);
                    }
                }
            }
            Ok(EXIT_OK)
        }
        Command::Causes { format } => {
            match format {
                ListFormat::Json => println!(
                    "{}",
                    serde_json::to_string_pretty(guardrail::causes::CAUSES)?
                ),
                ListFormat::Table => {
                    for c in guardrail::causes::CAUSES {
                        let mut also: Vec<&str> = c.aliases.to_vec();
                        also.extend(c.broader);
                        println!("{:<44} {}", c.slug, c.description);
                        if !also.is_empty() {
                            println!("{:<44} also: {}", "", also.join(", "));
                        }
                    }
                }
            }
            Ok(EXIT_OK)
        }
        Command::Explain { rule_id, policy } => {
            let engine = build_engine(&ScanOptions {
                policy_paths: policy,
                ..Default::default()
            })?;
            let Some(r) = engine.rules().into_iter().find(|r| r.id == rule_id) else {
                bail!("unknown rule `{rule_id}` (see `guardrail rules`)");
            };
            println!("{} [{}]\n{}\n", r.id, r.severity, r.title);
            println!("Why it matters:\n  {}\n", r.rationale);
            println!("Remediation:\n  {}\n", r.remediation.summary);
            if let Some(tf) = &r.remediation.terraform {
                println!("Terraform:\n{}\n", indent(tf));
            }
            if let Some(k) = &r.remediation.kubernetes {
                println!("Kubernetes:\n{}\n", indent(k));
            }
            if !r.controls.is_empty() {
                println!("Controls (approximate):");
                for c in &r.controls {
                    println!("  {} {} {}", c.framework, c.id, c.title);
                }
            }
            Ok(EXIT_OK)
        }
    }
}

fn indent(s: &str) -> String {
    s.lines()
        .map(|l| format!("    {l}"))
        .collect::<Vec<_>>()
        .join("\n")
}

fn run_scan(args: ScanArgs) -> anyhow::Result<u8> {
    let mut settings = match &args.config {
        Some(path) => guardrail::settings::Settings::from_file(path)?,
        None => Default::default(),
    };
    if args.no_context {
        settings.context.escalate = false;
    }
    let opts = ScanOptions {
        settings,
        paths: args.paths,
        aws_fixtures: args.aws_fixture,
        policy_paths: args.policy,
        waivers: args.waivers,
        controls: args.controls,
        builtin_rules: !args.no_builtin,
        only: args.only,
        skip: args.skip,
        now: args.now.unwrap_or_else(Utc::now),
    };
    let report = scan(&opts)?;

    for (fmt, path) in &args.reports {
        let body = report.render(*fmt, false)?;
        std::fs::write(path, body).with_context(|| format!("writing {}", path.display()))?;
    }

    let color = !args.no_color
        && args.output.is_none()
        && std::env::var_os("NO_COLOR").is_none()
        && std::io::stdout().is_terminal();
    let body = report.render(args.format, color)?;
    match &args.output {
        Some(path) => {
            std::fs::write(path, body).with_context(|| format!("writing {}", path.display()))?
        }
        None => {
            let mut out = std::io::stdout().lock();
            out.write_all(body.as_bytes())?;
            if !body.ends_with('\n') {
                out.write_all(b"\n")?;
            }
        }
    }

    let failing = report.failing(args.fail_on);
    if failing > 0 {
        eprintln!(
            "guardrail: {failing} unwaived finding(s) at or above `{}` severity",
            args.fail_on
        );
        Ok(EXIT_FINDINGS)
    } else {
        Ok(EXIT_OK)
    }
}

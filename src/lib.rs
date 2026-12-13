//! guardrail: policy-as-code for Terraform plans, Kubernetes manifests and live AWS posture,
//! producing audit-ready compliance evidence.
//!
//! Pipeline: **inputs** ([`input`]) are normalised into one [`model::Inventory`]; the
//! [`engine::Engine`] runs built-in Rust rules ([`rules`]) and user Rego policies ([`rego`])
//! against it, applies [`waiver`]s, and produces a [`report::Report`] that renders to terminal,
//! JSON, SARIF, JUnit or a markdown evidence report.

pub mod causes;
pub mod context;
pub mod controls;
pub mod engine;
pub mod input;
pub mod model;
pub mod policy_doc;
pub mod rego;
pub mod report;
pub mod rules;
pub mod settings;
pub mod util;
pub mod waiver;

use std::path::PathBuf;

use anyhow::Context;
use chrono::{DateTime, Utc};

use crate::controls::ControlCatalog;
use crate::engine::{Engine, ScanContext};
use crate::input::{InputKind, Loaded};
use crate::report::Report;
use crate::settings::Settings;

/// Everything needed to run one scan. The CLI is a thin layer over this.
#[derive(Debug, Clone)]
pub struct ScanOptions {
    /// Files or directories; each file is sniffed (plan JSON, manifests, aws.json).
    pub paths: Vec<PathBuf>,
    /// Files that are always treated as AWS posture snapshots.
    pub aws_fixtures: Vec<PathBuf>,
    /// Rego policy files or directories.
    pub policy_paths: Vec<PathBuf>,
    pub waivers: Option<PathBuf>,
    /// Extra control catalog layered over the built-in mappings.
    pub controls: Option<PathBuf>,
    pub builtin_rules: bool,
    /// Rule ids or globs to keep (empty = all).
    pub only: Vec<String>,
    /// Rule ids or globs to drop.
    pub skip: Vec<String>,
    /// Rule settings and the context escalation switch (`--config`).
    pub settings: Settings,
    pub now: DateTime<Utc>,
}

impl Default for ScanOptions {
    fn default() -> Self {
        Self {
            paths: Vec::new(),
            aws_fixtures: Vec::new(),
            policy_paths: Vec::new(),
            waivers: None,
            controls: None,
            builtin_rules: true,
            only: Vec::new(),
            skip: Vec::new(),
            settings: Settings::default(),
            now: Utc::now(),
        }
    }
}

impl ScanOptions {
    pub fn new(paths: impl IntoIterator<Item = impl Into<PathBuf>>) -> Self {
        Self {
            paths: paths.into_iter().map(Into::into).collect(),
            ..Default::default()
        }
    }
}

/// Build the engine (rules, policies, controls) described by `opts`.
pub fn build_engine(opts: &ScanOptions) -> anyhow::Result<Engine> {
    let mut catalog = ControlCatalog::builtin();
    if let Some(path) = &opts.controls {
        catalog.merge(ControlCatalog::from_file(path)?);
    }
    let mut engine = if opts.builtin_rules {
        Engine::with_settings(catalog, &opts.settings)
    } else {
        let mut e = Engine::empty(catalog);
        e.set_context_escalation(opts.settings.context.escalate);
        e
    };
    engine.load_rego(&opts.policy_paths)?;
    let matches = |id: &str, pats: &[String]| pats.iter().any(|p| util::wildcard_match(p, id));
    engine.retain(|m| {
        (opts.only.is_empty() || matches(&m.id, &opts.only)) && !matches(&m.id, &opts.skip)
    });
    Ok(engine)
}

/// Load inputs, evaluate every rule and return the report.
pub fn scan(opts: &ScanOptions) -> anyhow::Result<Report> {
    let engine = build_engine(opts)?;
    let mut loaded: Loaded = input::load_paths(&opts.paths)?;
    for f in &opts.aws_fixtures {
        input::load_file(f, Some(InputKind::AwsPosture), &mut loaded)?;
    }
    let mut ctx = ScanContext::new(opts.now);
    ctx.input_hash = loaded.input_hash();
    ctx.warnings = std::mem::take(&mut loaded.warnings);
    if loaded.inputs.is_empty() {
        ctx.warnings.push(
            "no supported inputs found (Terraform plan JSON, Kubernetes YAML, aws.json)".into(),
        );
    }
    if let Some(path) = &opts.waivers {
        ctx.waivers = waiver::load(path).with_context(|| "loading waivers")?;
        ctx.waiver_file = Some(path.display().to_string());
    }
    ctx.inputs = loaded.inputs;
    Ok(engine.scan(&loaded.inventory, ctx))
}

//! The policy engine: runs every rule against an [`Inventory`], applies waivers and assembles a
//! [`Report`].

mod rule;

use std::collections::{BTreeMap, HashSet};
use std::path::PathBuf;

use anyhow::bail;
use chrono::{DateTime, Utc};

pub use rule::{
    Domain, Evidence, Outcome, ParseSeverityError, Remediation, Rule, RuleMeta, RuleSource,
    Severity, Violation,
};

use crate::context::Context;
use crate::controls::ControlCatalog;
use crate::input::InputFile;
use crate::model::{Inventory, Location};
use crate::report::{
    CheckResult, CheckStatus, Finding, FrameworkInfo, Report, ToolInfo, WaiverState,
};
use crate::settings::Settings;
use crate::util::sha256_hex;
use crate::waiver::{Waiver, WaiverRecord, WaiverStatus};

/// Rule id used for findings raised by expired waivers.
pub const WAIVER_EXPIRED_RULE: &str = "waiver-expired";

/// Everything about a scan that is not the inventory itself.
#[derive(Debug, Clone)]
pub struct ScanContext {
    pub now: DateTime<Utc>,
    pub inputs: Vec<InputFile>,
    pub input_hash: String,
    pub waivers: Vec<Waiver>,
    pub waiver_file: Option<String>,
    pub warnings: Vec<String>,
}

impl ScanContext {
    pub fn new(now: DateTime<Utc>) -> Self {
        Self {
            now,
            inputs: Vec::new(),
            input_hash: sha256_hex(b""),
            waivers: Vec::new(),
            waiver_file: None,
            warnings: Vec::new(),
        }
    }
}

pub struct Engine {
    rules: Vec<Box<dyn Rule>>,
    catalog: ControlCatalog,
    /// Apply the exposure-context escalation policy ([`crate::context`]).
    context_escalation: bool,
}

impl Engine {
    /// An engine with no rules.
    pub fn empty(catalog: ControlCatalog) -> Self {
        Self {
            rules: Vec::new(),
            catalog,
            context_escalation: true,
        }
    }

    /// An engine with every built-in rule registered (default settings).
    pub fn with_builtin_rules(catalog: ControlCatalog) -> Self {
        Self::with_settings(catalog, &Settings::default())
    }

    /// An engine with every built-in rule registered, configured by `settings`.
    pub fn with_settings(catalog: ControlCatalog, settings: &Settings) -> Self {
        let mut engine = Self::empty(catalog);
        engine.context_escalation = settings.context.escalate;
        for rule in crate::rules::builtin_with(settings) {
            engine.add_rule(rule).expect("built-in rule ids are unique");
        }
        engine
    }

    /// Turn the context escalation layer on or off.
    pub fn set_context_escalation(&mut self, on: bool) {
        self.context_escalation = on;
    }

    pub fn add_rule(&mut self, rule: Box<dyn Rule>) -> anyhow::Result<()> {
        let id = &rule.meta().id;
        if id == WAIVER_EXPIRED_RULE || self.rules.iter().any(|r| &r.meta().id == id) {
            bail!("duplicate rule id `{id}`");
        }
        self.rules.push(rule);
        Ok(())
    }

    /// Load every `*.rego` file under the given files/directories as user policies.
    pub fn load_rego(&mut self, paths: &[PathBuf]) -> anyhow::Result<usize> {
        if paths.is_empty() {
            return Ok(0);
        }
        let policies = crate::rego::load(paths)?;
        let n = policies.len();
        for p in policies {
            self.catalog
                .add_rule_mapping(&p.meta().id, p.declared_controls());
            self.add_rule(Box::new(p))?;
        }
        Ok(n)
    }

    /// Keep only rules for which `keep` returns true (used by `--only` / `--skip`).
    pub fn retain(&mut self, mut keep: impl FnMut(&RuleMeta) -> bool) {
        self.rules.retain(|r| keep(r.meta()));
    }

    pub fn catalog(&self) -> &ControlCatalog {
        &self.catalog
    }

    /// Rule metadata with control mappings resolved.
    pub fn rules(&self) -> Vec<RuleMeta> {
        let mut metas: Vec<RuleMeta> = self
            .rules
            .iter()
            .map(|r| self.resolved_meta(r.meta()))
            .collect();
        metas.push(self.resolved_meta(&waiver_expired_meta()));
        metas
    }

    fn resolved_meta(&self, meta: &RuleMeta) -> RuleMeta {
        let mut m = meta.clone();
        m.controls = self.catalog.for_rule(&m.id);
        m
    }

    pub fn scan(&self, inventory: &Inventory, mut ctx: ScanContext) -> Report {
        let today = ctx.now.date_naive();
        let rules = self.rules();
        let meta_by_id: BTreeMap<&str, &RuleMeta> =
            rules.iter().map(|m| (m.id.as_str(), m)).collect();

        let mut findings = Vec::new();
        let mut evaluated: Vec<(String, String)> = Vec::new();
        let mut waiver_hits = vec![0usize; ctx.waivers.len()];
        let context = Context::build(inventory);

        for rule in &self.rules {
            let meta = meta_by_id[rule.meta().id.as_str()];
            let mut outcome = Outcome::default();
            if let Err(e) = rule.evaluate(inventory, &mut outcome) {
                ctx.warnings
                    .push(format!("rule `{}` failed to evaluate: {e:#}", meta.id));
                continue;
            }
            evaluated.extend(
                outcome
                    .evaluated
                    .iter()
                    .map(|r| (meta.id.clone(), r.clone())),
            );
            for v in outcome.violations {
                let mut finding = build_finding(meta, v, inventory);
                if self.context_escalation {
                    apply_context(&context, &mut finding);
                }
                if let Some((idx, w)) = ctx
                    .waivers
                    .iter()
                    .enumerate()
                    .find(|(_, w)| w.matches(&finding.rule_id, &finding.resource_id))
                {
                    waiver_hits[idx] += 1;
                    finding.waiver = Some(WaiverState {
                        waiver: w.label(),
                        justification: w.justification.clone(),
                        approved_by: w.approved_by.clone(),
                        expires: w.expires,
                        expired: w.is_expired(today),
                    });
                }
                findings.push(finding);
            }
        }

        // Expired waivers fail the build on their own.
        let waiver_meta = meta_by_id[WAIVER_EXPIRED_RULE];
        let mut waiver_records = Vec::with_capacity(ctx.waivers.len());
        for (w, hits) in ctx.waivers.iter().zip(&waiver_hits) {
            let expired = w.is_expired(today);
            let status = match (expired, *hits) {
                (true, _) => WaiverStatus::Expired,
                (false, 0) => WaiverStatus::Unused,
                (false, _) => WaiverStatus::Active,
            };
            if expired {
                let id = format!("waiver/{}", w.label());
                let v = Violation::for_id(
                    &id,
                    "waiver-expired",
                    format!(
                        "Waiver for rule `{}` on `{}` expired on {}; renew it with a fresh justification or fix the finding",
                        w.rule, w.resource, w.expires
                    ),
                )
                .evidence("expires", w.expires.to_string())
                .evidence("justification", w.justification.clone());
                let mut f = build_finding(waiver_meta, v, inventory);
                f.resource_type = "guardrail:waiver".into();
                f.location = Location {
                    file: ctx.waiver_file.clone().unwrap_or_default(),
                    line: None,
                };
                evaluated.push((WAIVER_EXPIRED_RULE.into(), id));
                findings.push(f);
            } else if *hits == 0 {
                ctx.warnings.push(format!(
                    "waiver `{}` did not match any finding (consider removing it)",
                    w.label()
                ));
            }
            waiver_records.push(WaiverRecord {
                waiver: w.clone(),
                status,
                matched: *hits,
            });
        }

        findings.sort_by(|a, b| {
            b.severity
                .cmp(&a.severity)
                .then_with(|| a.rule_id.cmp(&b.rule_id))
                .then_with(|| a.resource_id.cmp(&b.resource_id))
                .then_with(|| a.cause.cmp(&b.cause))
        });

        let results = build_results(&evaluated, &findings);
        let referenced: HashSet<&str> = rules
            .iter()
            .flat_map(|m| m.controls.iter().map(|c| c.framework.as_str()))
            .collect();
        let frameworks = self
            .catalog
            .frameworks
            .iter()
            .filter(|(id, _)| referenced.contains(id.as_str()))
            .map(|(id, f)| {
                (
                    id.clone(),
                    FrameworkInfo {
                        name: f.name.clone(),
                        version: f.version.clone(),
                    },
                )
            })
            .collect();

        Report {
            tool: ToolInfo::current(),
            generated_at: ctx.now,
            input_hash: ctx.input_hash,
            inputs: ctx.inputs,
            resource_count: inventory.len(),
            rules,
            findings,
            results,
            waivers: waiver_records,
            warnings: ctx.warnings,
            frameworks,
            control_disclaimer: self.catalog.disclaimer.clone(),
        }
    }
}

fn build_finding(meta: &RuleMeta, v: Violation, inventory: &Inventory) -> Finding {
    let resource = inventory.get(&v.resource_id);
    let located = resource.or_else(|| v.location_of.as_deref().and_then(|id| inventory.get(id)));
    let fingerprint =
        sha256_hex(format!("{}|{}|{}|{}", meta.id, v.resource_id, v.cause, v.message).as_bytes())
            [..16]
            .to_string();
    let severity = v.severity.unwrap_or(meta.severity);
    let cause = crate::causes::canonical(&v.cause);
    Finding {
        rule_id: meta.id.clone(),
        title: meta.title.clone(),
        severity,
        base_severity: severity,
        severity_reason: None,
        resource_id: v.resource_id,
        resource_type: resource.map(|r| r.type_name.clone()).unwrap_or_default(),
        origin: resource
            .map(|r| r.origin.label().to_string())
            .unwrap_or_default(),
        location: located.map(|r| r.location.clone()).unwrap_or_default(),
        cause_aliases: crate::causes::alternatives(&cause),
        cause,
        message: v.message,
        evidence: v.evidence,
        remediation: meta.remediation.clone(),
        controls: meta.controls.clone(),
        fingerprint,
        waiver: None,
    }
}

/// Raise (or explicitly keep) a finding's severity from its exposure context.
fn apply_context(context: &Context<'_>, f: &mut Finding) {
    let Some(adj) = context.adjust(&f.cause, &f.resource_id, f.base_severity) else {
        return;
    };
    f.severity = adj.severity;
    f.severity_reason = Some(adj.reason);
    for (key, value) in adj.evidence {
        if !f.evidence.iter().any(|e| e.key == key) {
            f.evidence.push(Evidence { key, value });
        }
    }
}

fn build_results(evaluated: &[(String, String)], findings: &[Finding]) -> Vec<CheckResult> {
    let mut results: Vec<CheckResult> = evaluated
        .iter()
        .map(|(rule, resource)| {
            let matching: Vec<&Finding> = findings
                .iter()
                .filter(|f| &f.rule_id == rule && &f.resource_id == resource)
                .collect();
            let status = if matching.is_empty() {
                CheckStatus::Pass
            } else if matching.iter().all(|f| !f.is_active()) {
                CheckStatus::Waived
            } else {
                CheckStatus::Fail
            };
            CheckResult {
                rule_id: rule.clone(),
                resource_id: resource.clone(),
                status,
            }
        })
        .collect();
    results.sort_by(|a, b| {
        a.rule_id
            .cmp(&b.rule_id)
            .then_with(|| a.resource_id.cmp(&b.resource_id))
    });
    results.dedup_by(|a, b| a.rule_id == b.rule_id && a.resource_id == b.resource_id);
    results
}

fn waiver_expired_meta() -> RuleMeta {
    RuleMeta::builtin(
        WAIVER_EXPIRED_RULE,
        "Waiver has expired",
        Severity::High,
        Domain::Any,
    )
    .rationale(
        "Exceptions are time-boxed so that accepted risk is re-reviewed. An expired waiver means \
         the risk acceptance lapsed; auditors treat lapsed exceptions as control failures.",
    )
    .remediation(
        "Fix the underlying finding and delete the waiver, or renew it with a new expiry date, \
         a current justification and approver.",
    )
}

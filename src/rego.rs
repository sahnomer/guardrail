//! User policies in Rego, evaluated with Microsoft's `regorus` interpreter.
//!
//! Conventions (familiar to OPA / conftest users):
//!
//! ```rego
//! package guardrail.require_owner_tag
//! import rego.v1
//!
//! metadata := {
//!     "id": "org-require-owner-tag",
//!     "title": "Resources must carry an owner tag",
//!     "severity": "medium",
//!     "rationale": "Ownership is required for incident routing and cost allocation.",
//!     "remediation": "Add tags = { owner = \"team-x\" }",
//!     "resource_types": ["aws_s3_bucket", "aws_instance"],
//!     "controls": {"soc2": ["CC6.1"]},
//! }
//!
//! deny contains v if {
//!     some r in input.resources
//!     r.type in metadata.resource_types
//!     not r.raw.tags.owner
//!     v := {"resource": r.id, "msg": sprintf("%s has no owner tag", [r.id]), "cause": "missing-owner-tag"}
//! }
//! ```
//!
//! * `input.resources` is the normalised inventory (`id`, `type`, `name`, `origin`, `location`,
//!   typed `spec`, and the original attributes under `raw`).
//! * `deny` / `violation` results use the metadata severity; `warn` results are `low`.
//! * A result may be a plain string (applies to the whole input) or an object with `msg`, and
//!   optionally `resource`, `severity`, `cause`, `evidence` (object of strings).
//! * Every package with a `metadata` rule, or any package under `guardrail.*`, is a policy;
//!   other packages are treated as helper libraries. Files ending in `_test.rego` are skipped.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use anyhow::{Context, bail};
use serde::Deserialize;
use serde_json::Value;

use crate::engine::{
    Domain, Outcome, Remediation, Rule, RuleMeta, RuleSource, Severity, Violation,
};
use crate::model::Inventory;

#[derive(Debug, Default, Deserialize)]
struct Metadata {
    id: Option<String>,
    title: Option<String>,
    severity: Option<String>,
    #[serde(alias = "description")]
    rationale: Option<String>,
    remediation: Option<RemediationField>,
    #[serde(default)]
    resource_types: Vec<String>,
    #[serde(default)]
    controls: BTreeMap<String, Vec<String>>,
    #[serde(default)]
    references: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum RemediationField {
    Text(String),
    Full(Remediation),
}

pub struct RegoPolicy {
    meta: RuleMeta,
    engine: regorus::Engine,
    package: String,
    resource_types: Vec<String>,
    controls: BTreeMap<String, Vec<String>>,
}

impl RegoPolicy {
    pub fn package(&self) -> &str {
        &self.package
    }

    /// Control mappings declared in the policy's metadata.
    pub fn declared_controls(&self) -> BTreeMap<String, Vec<String>> {
        self.controls.clone()
    }
}

fn rego_files(paths: &[PathBuf]) -> anyhow::Result<Vec<PathBuf>> {
    fn walk(p: &Path, out: &mut Vec<PathBuf>) -> anyhow::Result<()> {
        if p.is_dir() {
            for e in std::fs::read_dir(p).with_context(|| format!("listing {}", p.display()))? {
                walk(&e?.path(), out)?;
            }
        } else if p.extension().is_some_and(|e| e == "rego")
            && !p.to_string_lossy().ends_with("_test.rego")
        {
            out.push(p.to_path_buf());
        }
        Ok(())
    }
    let mut out = Vec::new();
    for p in paths {
        if !p.exists() {
            bail!("policy path {} does not exist", p.display());
        }
        walk(p, &mut out)?;
    }
    out.sort();
    Ok(out)
}

fn to_json(v: &regorus::Value) -> Value {
    serde_json::to_value(v).unwrap_or(Value::Null)
}

/// Evaluate `query`; `None` when the rule is undefined.
fn query(engine: &mut regorus::Engine, q: &str) -> anyhow::Result<Option<Value>> {
    let results = engine
        .eval_query(q.to_string(), false)
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    Ok(results
        .result
        .first()
        .and_then(|r| r.expressions.first())
        .map(|e| to_json(&e.value)))
}

/// Load all Rego policies under `paths`.
pub fn load(paths: &[PathBuf]) -> anyhow::Result<Vec<RegoPolicy>> {
    let files = rego_files(paths)?;
    if files.is_empty() {
        return Ok(Vec::new());
    }
    let mut engine = regorus::Engine::new();
    let mut origin: BTreeMap<String, String> = BTreeMap::new();
    for f in &files {
        let text =
            std::fs::read_to_string(f).with_context(|| format!("reading {}", f.display()))?;
        let pkg = engine
            .add_policy(f.display().to_string(), text)
            .map_err(|e| anyhow::anyhow!("{e}"))
            .with_context(|| format!("compiling Rego policy {}", f.display()))?;
        origin.entry(pkg).or_insert_with(|| f.display().to_string());
    }

    let mut policies = Vec::new();
    for package in engine.get_packages().map_err(|e| anyhow::anyhow!("{e}"))? {
        let mut probe = engine.clone();
        probe.set_input(regorus::Value::new_object());
        let raw_meta = query(&mut probe, &format!("{package}.metadata"))
            .with_context(|| format!("evaluating {package}.metadata"))?;
        if raw_meta.is_none() && !package.starts_with("data.guardrail.") {
            continue; // helper library
        }
        let md: Metadata = match raw_meta {
            Some(v) => serde_json::from_value(v)
                .with_context(|| format!("{package}.metadata has an unexpected shape"))?,
            None => Metadata::default(),
        };
        let default_id = package
            .trim_start_matches("data.")
            .trim_start_matches("guardrail.")
            .replace(['.', '_'], "-");
        let id = md.id.unwrap_or(default_id);
        let severity = match md.severity.as_deref() {
            Some(s) => s
                .parse::<Severity>()
                .with_context(|| format!("{package}.metadata.severity"))?,
            None => Severity::Medium,
        };
        let remediation = match md.remediation {
            Some(RemediationField::Text(t)) => Remediation {
                summary: t,
                ..Default::default()
            },
            Some(RemediationField::Full(r)) => r,
            None => Remediation::default(),
        };
        let meta = RuleMeta {
            title: md.title.unwrap_or_else(|| id.clone()),
            id,
            severity,
            domain: Domain::Any,
            rationale: md.rationale.unwrap_or_default(),
            remediation,
            references: md.references,
            source: RuleSource::Rego {
                path: origin.get(&package).cloned().unwrap_or_default(),
                package: package.clone(),
            },
            controls: Vec::new(),
        };
        policies.push(RegoPolicy {
            meta,
            engine: engine.clone(),
            package,
            resource_types: md.resource_types,
            controls: md.controls,
        });
    }
    Ok(policies)
}

impl Rule for RegoPolicy {
    fn meta(&self) -> &RuleMeta {
        &self.meta
    }

    fn evaluate(&self, inventory: &Inventory, out: &mut Outcome) -> anyhow::Result<()> {
        let mut engine = self.engine.clone();
        let input = serde_json::json!({ "resources": inventory.resources });
        engine.set_input(
            regorus::Value::from_json_str(&input.to_string())
                .map_err(|e| anyhow::anyhow!("{e}"))?,
        );

        for r in &inventory.resources {
            if self.resource_types.is_empty() || self.resource_types.contains(&r.type_name) {
                out.checked(r);
            }
        }

        for (rule, default_sev) in [
            ("deny", self.meta.severity),
            ("violation", self.meta.severity),
            ("warn", Severity::Low),
        ] {
            let Some(results) = query(&mut engine, &format!("{}.{rule}", self.package))? else {
                continue;
            };
            let items = match results {
                Value::Array(a) => a,
                other => vec![other],
            };
            for item in items {
                out.report(parse_result(&item, default_sev, &self.meta.id)?);
            }
        }
        Ok(())
    }
}

fn parse_result(item: &Value, default_sev: Severity, rule_id: &str) -> anyhow::Result<Violation> {
    let (msg, obj) = match item {
        Value::String(s) => (s.clone(), None),
        Value::Object(o) => (
            o.get("msg")
                .or_else(|| o.get("message"))
                .and_then(Value::as_str)
                .unwrap_or(rule_id)
                .to_string(),
            Some(o),
        ),
        other => bail!("rule {rule_id}: unsupported result {other}"),
    };
    let get = |k: &str| obj.and_then(|o| o.get(k)).and_then(Value::as_str);
    let mut v = Violation::for_id(
        get("resource").or_else(|| get("id")).unwrap_or("(input)"),
        get("cause").unwrap_or(rule_id),
        msg,
    );
    let sev = match get("severity") {
        Some(s) => s
            .parse()
            .with_context(|| format!("rule {rule_id}: result severity"))?,
        None => default_sev,
    };
    v = v.severity(sev);
    if let Some(ev) = obj
        .and_then(|o| o.get("evidence"))
        .and_then(Value::as_object)
    {
        for (k, val) in ev {
            let s = val
                .as_str()
                .map(str::to_string)
                .unwrap_or_else(|| val.to_string());
            v = v.evidence(k, s);
        }
    }
    Ok(v)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::*;

    fn write(dir: &Path, name: &str, body: &str) {
        std::fs::write(dir.join(name), body).unwrap();
    }

    #[test]
    fn loads_policies_and_reports_violations() {
        let dir = tempfile::tempdir().unwrap();
        write(
            dir.path(),
            "tags.rego",
            r#"package guardrail.tags
import rego.v1
metadata := {"id": "org-owner-tag", "severity": "high", "resource_types": ["aws_s3_bucket"],
             "controls": {"soc2": ["CC6.1"]}, "remediation": "add an owner tag"}
deny contains v if {
  some r in input.resources
  r.type == "aws_s3_bucket"
  not r.raw.tags.owner
  v := {"resource": r.id, "msg": sprintf("%s has no owner tag", [r.id]), "cause": "missing-owner-tag",
        "evidence": {"tags": "none"}}
}
warn contains "global advisory" if { count(input.resources) > 0 }
"#,
        );
        write(
            dir.path(),
            "lib.rego",
            "package lib.util\nimport rego.v1\nx := 1\n",
        );
        write(
            dir.path(),
            "tags_test.rego",
            "package guardrail.tags_test\nthis is not valid rego\n",
        );

        let policies = load(&[dir.path().to_path_buf()]).unwrap();
        assert_eq!(policies.len(), 1, "helper library and tests are skipped");
        let p = &policies[0];
        assert_eq!(p.meta().id, "org-owner-tag");
        assert_eq!(p.meta().remediation.summary, "add an owner tag");
        assert_eq!(p.declared_controls()["soc2"], vec!["CC6.1".to_string()]);

        let inv = Inventory {
            resources: vec![Resource {
                id: "aws_s3_bucket.logs".into(),
                type_name: "aws_s3_bucket".into(),
                name: "logs".into(),
                origin: Origin::Terraform {
                    address: "aws_s3_bucket.logs".into(),
                    actions: vec!["create".into()],
                },
                location: Location::default(),
                spec: Spec::Unmodelled,
                unknown: Default::default(),
                raw: serde_json::json!({"tags": {}}),
            }],
        };
        let mut out = Outcome::default();
        p.evaluate(&inv, &mut out).unwrap();
        assert_eq!(out.violations.len(), 2);
        let deny = out
            .violations
            .iter()
            .find(|v| v.cause == "missing-owner-tag")
            .unwrap();
        assert_eq!(deny.resource_id, "aws_s3_bucket.logs");
        assert_eq!(deny.severity, Some(Severity::High));
        assert_eq!(deny.evidence[0].value, "none");
        let warn = out
            .violations
            .iter()
            .find(|v| v.resource_id == "(input)")
            .unwrap();
        assert_eq!(warn.severity, Some(Severity::Low));
    }

    #[test]
    fn syntax_errors_are_reported_with_the_file() {
        let dir = tempfile::tempdir().unwrap();
        write(
            dir.path(),
            "bad.rego",
            "package guardrail.bad\ndeny contains x if {\n",
        );
        let err = load(&[dir.path().to_path_buf()]).err().unwrap();
        assert!(format!("{err:#}").contains("bad.rego"));
    }
}

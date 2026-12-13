//! Built-in rules.
//!
//! Each rule is a [`RuleMeta`] plus a check function, adapted to the [`Rule`] trait by
//! [`BuiltinRule`]. Adding a built-in rule = one function and one entry in [`builtin`];
//! adding a *user* rule needs no Rust at all (drop a `.rego` file into a policy directory).

pub mod aws;
pub mod k8s;
pub mod net;

use crate::engine::{Outcome, Rule, RuleMeta};
use crate::model::Inventory;

pub type CheckFn = fn(&Inventory, &mut Outcome);

pub struct BuiltinRule {
    meta: RuleMeta,
    check: CheckFn,
}

impl BuiltinRule {
    pub fn new(meta: RuleMeta, check: CheckFn) -> Self {
        Self { meta, check }
    }
}

impl Rule for BuiltinRule {
    fn meta(&self) -> &RuleMeta {
        &self.meta
    }

    fn evaluate(&self, inventory: &Inventory, out: &mut Outcome) -> anyhow::Result<()> {
        (self.check)(inventory, out);
        Ok(())
    }
}

/// Every built-in rule with default settings, in a stable order.
pub fn builtin() -> Vec<Box<dyn Rule>> {
    builtin_with(&crate::settings::Settings::default())
}

/// Every built-in rule, configured by `settings`, in a stable order.
pub fn builtin_with(settings: &crate::settings::Settings) -> Vec<Box<dyn Rule>> {
    let mut rules: Vec<Box<dyn Rule>> = aws::rules()
        .into_iter()
        .map(|r| Box::new(r) as Box<dyn Rule>)
        .collect();
    rules.extend(aws::trust_rules(&settings.oidc));
    rules.extend(
        k8s::rules()
            .into_iter()
            .map(|r| Box::new(r) as Box<dyn Rule>),
    );
    rules
}

#[cfg(test)]
pub(crate) mod testutil {
    use crate::engine::{Outcome, Violation};
    use crate::model::*;

    pub fn resource(id: &str, spec: Spec) -> Resource {
        Resource {
            id: id.to_string(),
            type_name: "test".into(),
            name: id.to_string(),
            origin: Origin::AwsLive {
                account_id: "123456789012".into(),
                region: "us-east-1".into(),
            },
            location: Location::default(),
            spec,
            unknown: Default::default(),
            raw: serde_json::Value::Null,
        }
    }

    pub fn tf_resource(id: &str, spec: Spec) -> Resource {
        let mut r = resource(id, spec);
        r.origin = Origin::Terraform {
            address: id.to_string(),
            actions: vec!["create".into()],
        };
        r
    }

    /// Run the built-in rule `id` over `resources`.
    pub fn run(id: &str, resources: Vec<Resource>) -> Vec<Violation> {
        let rule = super::builtin()
            .into_iter()
            .find(|r| r.meta().id == id)
            .unwrap_or_else(|| panic!("no rule {id}"));
        let inv = Inventory { resources };
        let mut out = Outcome::default();
        rule.evaluate(&inv, &mut out).unwrap();
        out.violations
    }

    pub fn causes(v: &[Violation]) -> Vec<&str> {
        v.iter().map(|v| v.cause.as_str()).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn builtin_rules_are_documented_and_unique() {
        let rules = builtin();
        let mut ids = HashSet::new();
        let catalog = crate::controls::ControlCatalog::builtin();
        for r in &rules {
            let m = r.meta();
            assert!(ids.insert(m.id.clone()), "duplicate id {}", m.id);
            assert!(!m.rationale.is_empty(), "{} lacks rationale", m.id);
            assert!(
                !m.remediation.summary.is_empty(),
                "{} lacks remediation",
                m.id
            );
            assert!(
                m.remediation.terraform.is_some() || m.remediation.kubernetes.is_some(),
                "{} lacks a fix snippet",
                m.id
            );
            assert!(
                !catalog.for_rule(&m.id).is_empty(),
                "{} has no control mapping",
                m.id
            );
        }
        assert!(rules.len() >= 20);
    }
}

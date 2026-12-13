//! Built-in rules.
//!
//! Each rule is a [`RuleMeta`] plus a check function, adapted to the [`Rule`] trait by
//! [`BuiltinRule`]. Adding a built-in rule = one function and one entry in [`builtin`];
//! adding a *user* rule needs no Rust at all (drop a `.rego` file into a policy directory).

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

/// Every built-in rule, in a stable order.
pub fn builtin() -> Vec<Box<dyn Rule>> {
    // Rule modules register here as they are added.
    Vec::new()
}

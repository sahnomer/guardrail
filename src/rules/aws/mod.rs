//! AWS rules. They evaluate the normalised model, so each rule covers Terraform plans and live
//! posture alike.

mod compute;
mod iam;
mod network;
mod s3;
pub mod trust;

use super::BuiltinRule;
use crate::engine::Rule;
use crate::settings::OidcSettings;

pub fn rules() -> Vec<BuiltinRule> {
    let mut rules = s3::rules();
    rules.extend(network::rules());
    rules.extend(compute::rules());
    rules.extend(iam::rules());
    rules
}

/// Trust-policy rules (need settings).
pub fn trust_rules(settings: &OidcSettings) -> Vec<Box<dyn Rule>> {
    trust::rules(settings)
}

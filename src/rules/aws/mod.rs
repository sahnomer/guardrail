//! AWS rules. They evaluate the normalised model, so each rule covers Terraform plans and live
//! posture alike.

mod compute;
mod iam;
mod network;
mod s3;

use super::BuiltinRule;

pub fn rules() -> Vec<BuiltinRule> {
    let mut rules = s3::rules();
    rules.extend(network::rules());
    rules.extend(compute::rules());
    rules.extend(iam::rules());
    rules
}

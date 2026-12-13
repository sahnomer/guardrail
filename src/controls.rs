//! Compliance control catalog: frameworks, control titles and rule -> control mappings.
//!
//! The built-in catalog lives in `data/controls.yaml` and is embedded at compile time. Users can
//! layer their own file on top (`--controls`), and Rego policies can declare mappings in their
//! `metadata` rule.

use std::collections::BTreeMap;
use std::path::Path;

use anyhow::Context;
use serde::{Deserialize, Serialize};

const BUILTIN: &str = include_str!("../data/controls.yaml");

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ControlCatalog {
    #[serde(default)]
    pub disclaimer: String,
    #[serde(default)]
    pub frameworks: BTreeMap<String, Framework>,
    /// rule id -> framework id -> control ids
    #[serde(default)]
    pub mappings: BTreeMap<String, BTreeMap<String, Vec<String>>>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Framework {
    pub name: String,
    #[serde(default)]
    pub version: String,
    #[serde(default)]
    pub controls: BTreeMap<String, String>,
}

/// A resolved reference from a rule to one control.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ControlRef {
    pub framework: String,
    pub id: String,
    #[serde(default)]
    pub title: String,
}

impl ControlCatalog {
    pub fn builtin() -> Self {
        yaml_serde::from_str(BUILTIN).expect("embedded data/controls.yaml is valid")
    }

    pub fn from_file(path: &Path) -> anyhow::Result<Self> {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("reading control catalog {}", path.display()))?;
        yaml_serde::from_str(&text)
            .with_context(|| format!("parsing control catalog {}", path.display()))
    }

    /// Overlay `other` on top of `self`: frameworks and controls are merged, mappings for a rule
    /// in `other` replace the built-in mapping for that rule.
    pub fn merge(&mut self, other: ControlCatalog) {
        if !other.disclaimer.is_empty() {
            self.disclaimer = other.disclaimer;
        }
        for (id, fw) in other.frameworks {
            let entry = self.frameworks.entry(id).or_default();
            if !fw.name.is_empty() {
                entry.name = fw.name;
            }
            if !fw.version.is_empty() {
                entry.version = fw.version;
            }
            entry.controls.extend(fw.controls);
        }
        self.mappings.extend(other.mappings);
    }

    /// Register mappings declared by a policy (e.g. Rego metadata) unless the catalog already
    /// has an explicit mapping for that rule.
    pub fn add_rule_mapping(&mut self, rule_id: &str, mapping: BTreeMap<String, Vec<String>>) {
        if !mapping.is_empty() {
            self.mappings.entry(rule_id.to_string()).or_insert(mapping);
        }
    }

    pub fn for_rule(&self, rule_id: &str) -> Vec<ControlRef> {
        let Some(m) = self.mappings.get(rule_id) else {
            return Vec::new();
        };
        let mut refs: Vec<ControlRef> = m
            .iter()
            .flat_map(|(fw, ids)| {
                ids.iter().map(move |id| ControlRef {
                    framework: fw.clone(),
                    id: id.clone(),
                    title: self.control_title(fw, id),
                })
            })
            .collect();
        refs.sort();
        refs
    }

    pub fn control_title(&self, framework: &str, id: &str) -> String {
        self.frameworks
            .get(framework)
            .and_then(|f| f.controls.get(id))
            .cloned()
            .unwrap_or_default()
    }

    pub fn framework_label(&self, framework: &str) -> String {
        match self.frameworks.get(framework) {
            Some(f) if f.version.is_empty() => f.name.clone(),
            Some(f) => format!("{} {}", f.name, f.version),
            None => framework.to_string(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builtin_catalog_is_consistent() {
        let c = ControlCatalog::builtin();
        assert!(!c.disclaimer.is_empty());
        for (rule, fws) in &c.mappings {
            for (fw, ids) in fws {
                let f = c
                    .frameworks
                    .get(fw)
                    .unwrap_or_else(|| panic!("{rule}: unknown framework {fw}"));
                for id in ids {
                    assert!(
                        f.controls.contains_key(id),
                        "{rule}: {fw} control {id} has no title"
                    );
                }
            }
        }
    }

    #[test]
    fn overlay_replaces_rule_mapping() {
        let mut c = ControlCatalog::builtin();
        let overlay: ControlCatalog = yaml_serde::from_str(
            "frameworks:\n  internal:\n    name: ACME Controls\n    controls:\n      SEC-1: No public data\nmappings:\n  aws-s3-public-bucket:\n    internal: [SEC-1]\n",
        )
        .unwrap();
        c.merge(overlay);
        let refs = c.for_rule("aws-s3-public-bucket");
        assert_eq!(refs.len(), 1);
        assert_eq!(refs[0].title, "No public data");
    }
}

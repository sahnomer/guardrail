//! IAM / resource policy documents.
//!
//! AWS policy JSON is notoriously loose: `Statement`, `Action`, `Resource` and principal values may
//! each be a single string or an array, `Principal` may be the bare string `"*"`, and documents
//! returned by `GetAccountAuthorizationDetails` are URL-encoded. This module accepts all of those
//! forms and exposes small, well-tested predicates the rules build on.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

/// Deserialises either `"x"` or `["x", "y"]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum OneOrMany<T> {
    // `Many` first: with `T = serde_json::Value`, `One` would otherwise swallow arrays.
    Many(Vec<T>),
    One(T),
}

impl<T> Default for OneOrMany<T> {
    fn default() -> Self {
        OneOrMany::Many(Vec::new())
    }
}

impl<T> OneOrMany<T> {
    pub fn iter(&self) -> std::slice::Iter<'_, T> {
        match self {
            OneOrMany::One(v) => std::slice::from_ref(v).iter(),
            OneOrMany::Many(v) => v.iter(),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.iter().next().is_none()
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PolicyDocument {
    #[serde(rename = "Version", default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(rename = "Statement", default)]
    pub statements: OneOrMany<Statement>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Statement {
    #[serde(rename = "Sid", default, skip_serializing_if = "Option::is_none")]
    pub sid: Option<String>,
    #[serde(rename = "Effect")]
    pub effect: Effect,
    #[serde(rename = "Principal", default, skip_serializing_if = "Option::is_none")]
    pub principal: Option<Principal>,
    #[serde(
        rename = "NotPrincipal",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub not_principal: Option<Principal>,
    #[serde(
        rename = "Action",
        default,
        skip_serializing_if = "OneOrMany::is_empty"
    )]
    pub action: OneOrMany<String>,
    #[serde(
        rename = "NotAction",
        default,
        skip_serializing_if = "OneOrMany::is_empty"
    )]
    pub not_action: OneOrMany<String>,
    #[serde(
        rename = "Resource",
        default,
        skip_serializing_if = "OneOrMany::is_empty"
    )]
    pub resource: OneOrMany<String>,
    #[serde(
        rename = "NotResource",
        default,
        skip_serializing_if = "OneOrMany::is_empty"
    )]
    pub not_resource: OneOrMany<String>,
    #[serde(rename = "Condition", default, skip_serializing_if = "Option::is_none")]
    pub condition: Option<BTreeMap<String, BTreeMap<String, OneOrMany<serde_json::Value>>>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Effect {
    Allow,
    Deny,
}

/// `"*"` or `{"AWS": ..., "Service": ..., "Federated": ...}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Principal {
    Wildcard(String),
    Map(BTreeMap<String, OneOrMany<String>>),
}

impl Principal {
    /// True for `"*"`, `{"AWS": "*"}` or an AWS principal list containing `"*"`.
    pub fn is_anyone(&self) -> bool {
        match self {
            Principal::Wildcard(s) => s == "*",
            Principal::Map(m) => m
                .get("AWS")
                .is_some_and(|v| v.iter().any(|p| p == "*" || p == "arn:aws:iam::*:root")),
        }
    }
}

impl Principal {
    /// Values of one principal type (`Federated`, `Service`, `AWS`), case-insensitive key.
    pub fn of_type(&self, kind: &str) -> Vec<&str> {
        match self {
            Principal::Wildcard(_) => Vec::new(),
            Principal::Map(m) => m
                .iter()
                .filter(|(k, _)| k.eq_ignore_ascii_case(kind))
                .flat_map(|(_, v)| v.iter().map(String::as_str))
                .collect(),
        }
    }
}

/// One `operator -> key -> values` entry of a statement's `Condition` block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConditionEntry {
    /// e.g. `StringEquals`, `ForAnyValue:StringLike`, `StringNotEquals`.
    pub operator: String,
    /// As written (IAM matches keys case-insensitively).
    pub key: String,
    pub values: Vec<String>,
}

impl ConditionEntry {
    /// Operator without set qualifiers / `IfExists`, lower-cased (`stringlike`).
    pub fn base_operator(&self) -> String {
        let op = self.operator.to_ascii_lowercase();
        let op = op.rsplit(':').next().unwrap_or(&op).to_string();
        op.strip_suffix("ifexists").unwrap_or(&op).to_string()
    }

    /// Positive match operators that *restrict* who matches (StringEquals, StringLike, ...).
    /// Negated operators (`StringNotEquals`) and `Null` admit everyone not listed.
    pub fn is_positive_match(&self) -> bool {
        matches!(
            self.base_operator().as_str(),
            "stringequals" | "stringequalsignorecase" | "stringlike" | "arnequals" | "arnlike"
        )
    }

    /// Wildcards are only interpreted by the `*Like` operators.
    pub fn is_like(&self) -> bool {
        self.base_operator().ends_with("like")
    }

    pub fn is_if_exists(&self) -> bool {
        self.operator.to_ascii_lowercase().ends_with("ifexists")
    }

    /// `ForAllValues:` on a single-valued key also matches when the key is absent.
    pub fn is_for_all_values(&self) -> bool {
        self.operator
            .to_ascii_lowercase()
            .starts_with("forallvalues:")
    }

    /// Key suffix after the provider prefix (`token.actions.githubusercontent.com:sub` -> `sub`).
    pub fn claim(&self) -> &str {
        self.key.rsplit(':').next().unwrap_or(&self.key)
    }

    /// Provider prefix of the key (`token.actions.githubusercontent.com`).
    pub fn provider(&self) -> &str {
        self.key.rsplit_once(':').map(|(p, _)| p).unwrap_or("")
    }

    pub fn render(&self) -> String {
        format!(
            "{} {} = {}",
            self.operator,
            self.key,
            self.values.join(" | ")
        )
    }
}

/// Condition keys that scope a `Principal: "*"` statement to a known network, organisation or
/// account. A statement carrying one of these is not considered public (same spirit as the
/// rules AWS uses for `PolicyStatus.IsPublic`).
pub const RESTRICTING_CONDITION_KEYS: &[&str] = &[
    "aws:sourcevpce",
    "aws:sourcevpc",
    "aws:sourceip",
    "aws:sourcearn",
    "aws:sourceaccount",
    "aws:sourceowner",
    "aws:sourceorgid",
    "aws:sourceorgpaths",
    "aws:principalorgid",
    "aws:principalorgpaths",
    "aws:principalaccount",
    "aws:principalarn",
    "aws:userid",
];

impl Statement {
    pub fn is_allow(&self) -> bool {
        self.effect == Effect::Allow
    }

    /// Condition keys used by this statement, lower-cased.
    pub fn condition_keys(&self) -> Vec<String> {
        self.condition
            .iter()
            .flat_map(|ops| ops.values())
            .flat_map(|kv| kv.keys())
            .map(|k| k.to_ascii_lowercase())
            .collect()
    }

    /// Does a condition limit the caller to a known network, organisation or account?
    ///
    /// The key alone is not enough: the condition must also reject a request that does not carry
    /// the expected value, see [`Statement::pins`].
    pub fn has_restricting_condition(&self) -> bool {
        self.condition_keys()
            .iter()
            .any(|k| RESTRICTING_CONDITION_KEYS.contains(&k.as_str()) && self.pins(k))
    }

    /// True when a condition on `key` (case-insensitive) rejects every request without one of the
    /// listed values. These look like a restriction but are not one:
    ///
    /// - negated operators (`StringNotEquals`) admit everyone who is not listed;
    /// - `ForAllValues:` and `...IfExists` are also true when the key is absent from the request
    ///   (an anonymous caller has no `aws:PrincipalOrgID`), unless `Null: {key: false}` requires it;
    /// - a bare `*` with a `Like` operator, or `0.0.0.0/0`, admits every value.
    pub fn pins(&self, key: &str) -> bool {
        let conditions = self.conditions();
        let on_key = || {
            conditions
                .iter()
                .filter(|c| c.key.eq_ignore_ascii_case(key))
        };
        let presence_required = on_key().any(|c| {
            c.base_operator() == "null" && c.values.iter().all(|v| v.eq_ignore_ascii_case("false"))
        });
        on_key().any(|c| {
            let op = c.base_operator();
            let admits_everything = c.values.iter().any(|v| {
                (op.ends_with("like") && !v.is_empty() && v.trim_matches('*').is_empty())
                    || (op == "ipaddress" && matches!(v.as_str(), "0.0.0.0/0" | "::/0"))
            });
            (c.is_positive_match() || op == "ipaddress")
                && !admits_everything
                && (presence_required || !(c.is_for_all_values() || c.is_if_exists()))
        })
    }

    /// Flattened `Condition` block.
    pub fn conditions(&self) -> Vec<ConditionEntry> {
        let mut out = Vec::new();
        for (op, kv) in self.condition.iter().flatten() {
            for (key, vals) in kv {
                out.push(ConditionEntry {
                    operator: op.clone(),
                    key: key.clone(),
                    values: vals
                        .iter()
                        .map(|v| match v {
                            serde_json::Value::String(s) => s.clone(),
                            other => other.to_string(),
                        })
                        .collect(),
                });
            }
        }
        out
    }

    /// Does this statement grant `action` (directly or through a wildcard)?
    pub fn allows_action(&self, action: &str) -> bool {
        self.is_allow()
            && if self.not_action.is_empty() {
                self.actions().any(|a| action_matches(a, action))
            } else {
                !self.not_action.iter().any(|a| action_matches(a, action))
            }
    }

    /// Allow statement granting access to anyone on the internet.
    pub fn is_public_allow(&self) -> bool {
        if !self.is_allow() {
            return false;
        }
        let principal_public = self.principal.as_ref().is_some_and(Principal::is_anyone)
            || self.not_principal.is_some();
        principal_public && !self.has_restricting_condition()
    }

    pub fn actions(&self) -> impl Iterator<Item = &str> {
        self.action.iter().map(String::as_str)
    }

    pub fn resources(&self) -> impl Iterator<Item = &str> {
        self.resource.iter().map(String::as_str)
    }

    /// `Action: "*"` (or `*:*`) on `Resource: "*"`.
    pub fn is_full_admin(&self) -> bool {
        self.is_allow()
            && self.actions().any(|a| a == "*" || a == "*:*")
            && self.resources().any(|r| r == "*")
    }

    /// `Allow` + `NotAction` + `Resource: "*"`: grants everything *except* a short list, which is
    /// admin in practice and a classic way to slip past naive `Action: "*"` checks.
    pub fn is_not_action_allow(&self) -> bool {
        self.is_allow() && !self.not_action.is_empty() && self.resources().any(|r| r == "*")
    }

    /// Grants `iam:PassRole` (directly or through a wildcard) on every role.
    pub fn is_passrole_wildcard(&self) -> bool {
        self.is_allow()
            && self.actions().any(|a| action_matches(a, "iam:PassRole"))
            && self
                .resources()
                .any(|r| r == "*" || r == "arn:aws:iam::*:role/*" || r.ends_with(":role/*"))
    }
}

impl PolicyDocument {
    pub fn parse(json: &str) -> Result<Self, serde_json::Error> {
        serde_json::from_str(json)
    }

    /// Accepts plain JSON or the URL-encoded form returned by IAM APIs.
    pub fn parse_maybe_url_encoded(s: &str) -> Result<Self, serde_json::Error> {
        let trimmed = s.trim_start();
        if trimmed.starts_with('{') {
            return Self::parse(trimmed);
        }
        let decoded = percent_encoding::percent_decode_str(s).decode_utf8_lossy();
        Self::parse(&decoded)
    }

    /// Accepts a JSON string containing a document or an already-decoded JSON object.
    pub fn from_value(v: &serde_json::Value) -> Option<Self> {
        match v {
            serde_json::Value::String(s) if !s.is_empty() => Self::parse_maybe_url_encoded(s).ok(),
            serde_json::Value::Object(_) => serde_json::from_value(v.clone()).ok(),
            _ => None,
        }
    }

    pub fn statements(&self) -> impl Iterator<Item = &Statement> {
        self.statements.iter()
    }
}

/// IAM action matching with `*` and `?` wildcards, case-insensitive (as IAM is).
pub fn action_matches(pattern: &str, action: &str) -> bool {
    crate::util::wildcard_match_ci(pattern, action)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_single_statement_object_and_string_principal() {
        let doc = PolicyDocument::parse(
            r#"{"Version":"2012-10-17","Statement":{"Effect":"Allow","Principal":"*","Action":"s3:GetObject","Resource":"arn:aws:s3:::b/*"}}"#,
        )
        .unwrap();
        let st: Vec<_> = doc.statements().collect();
        assert_eq!(st.len(), 1);
        assert!(st[0].is_public_allow());
    }

    #[test]
    fn vpce_condition_is_not_public() {
        let doc = PolicyDocument::parse(
            r#"{"Statement":[{"Effect":"Allow","Principal":{"AWS":"*"},"Action":"s3:*","Resource":"*",
            "Condition":{"StringEquals":{"aws:SourceVpce":"vpce-1a2b3c4d"}}}]}"#,
        )
        .unwrap();
        assert!(!doc.statements().next().unwrap().is_public_allow());
    }

    #[test]
    fn wide_open_source_ip_is_still_public() {
        let doc = PolicyDocument::parse(
            r#"{"Statement":[{"Effect":"Allow","Principal":"*","Action":"s3:GetObject","Resource":"*",
            "Condition":{"IpAddress":{"aws:SourceIp":["0.0.0.0/0"]}}}]}"#,
        )
        .unwrap();
        assert!(doc.statements().next().unwrap().is_public_allow());
    }

    #[test]
    fn conditions_that_do_not_reject_unknown_callers_are_still_public() {
        let public = |condition: &str| {
            let doc = PolicyDocument::parse(&format!(
                r#"{{"Statement":[{{"Effect":"Allow","Principal":"*","Action":"s3:GetObject","Resource":"*",
                "Condition":{condition}}}]}}"#
            ))
            .unwrap();
            doc.statements().next().unwrap().is_public_allow()
        };
        for open in [
            // True for callers without the key, e.g. anonymous ones.
            r#"{"ForAllValues:StringEquals":{"aws:PrincipalOrgID":"o-a1b2c3d4e5"}}"#,
            r#"{"StringEqualsIfExists":{"aws:PrincipalOrgID":"o-a1b2c3d4e5"}}"#,
            r#"{"StringNotEquals":{"aws:PrincipalAccount":"123456789012"}}"#,
            r#"{"StringLike":{"aws:PrincipalArn":"*"}}"#,
            r#"{"NotIpAddress":{"aws:SourceIp":"203.0.113.0/24"}}"#,
        ] {
            assert!(public(open), "{open}");
        }
        for scoped in [
            r#"{"StringEquals":{"aws:PrincipalOrgID":"o-a1b2c3d4e5"}}"#,
            r#"{"ForAnyValue:StringLike":{"aws:PrincipalOrgPaths":"o-a1b2c3d4e5/*"}}"#,
            r#"{"ForAllValues:StringEquals":{"aws:PrincipalOrgID":"o-a1b2c3d4e5"},"Null":{"aws:PrincipalOrgID":"false"}}"#,
            r#"{"IpAddress":{"aws:SourceIp":"203.0.113.0/24"}}"#,
            r#"{"ArnLike":{"aws:SourceArn":"arn:aws:cloudfront::123456789012:distribution/*"}}"#,
        ] {
            assert!(!public(scoped), "{scoped}");
        }
    }

    #[test]
    fn deny_with_wildcard_principal_is_not_public() {
        let doc = PolicyDocument::parse(
            r#"{"Statement":[{"Effect":"Deny","Principal":"*","Action":"s3:*","Resource":"*",
            "Condition":{"Bool":{"aws:SecureTransport":"false"}}}]}"#,
        )
        .unwrap();
        assert!(!doc.statements().next().unwrap().is_public_allow());
    }

    #[test]
    fn decodes_url_encoded_iam_documents() {
        let enc = "%7B%22Version%22%3A%222012-10-17%22%2C%22Statement%22%3A%5B%7B%22Effect%22%3A%22Allow%22%2C%22Action%22%3A%22%2A%22%2C%22Resource%22%3A%22%2A%22%7D%5D%7D";
        let doc = PolicyDocument::parse_maybe_url_encoded(enc).unwrap();
        assert!(doc.statements().next().unwrap().is_full_admin());
    }

    #[test]
    fn detects_passrole_via_wildcards() {
        for action in ["iam:PassRole", "iam:*", "iam:Pass*", "*"] {
            let doc = PolicyDocument::parse(&format!(
                r#"{{"Statement":[{{"Effect":"Allow","Action":["ec2:RunInstances","{action}"],"Resource":"*"}}]}}"#
            ))
            .unwrap();
            assert!(
                doc.statements().next().unwrap().is_passrole_wildcard(),
                "{action}"
            );
        }
        let scoped = PolicyDocument::parse(
            r#"{"Statement":[{"Effect":"Allow","Action":"iam:PassRole","Resource":"arn:aws:iam::123456789012:role/app-task"}]}"#,
        )
        .unwrap();
        assert!(!scoped.statements().next().unwrap().is_passrole_wildcard());
    }

    #[test]
    fn not_action_allow_detected() {
        let doc = PolicyDocument::parse(
            r#"{"Statement":[{"Effect":"Allow","NotAction":["iam:*","organizations:*"],"Resource":"*"}]}"#,
        )
        .unwrap();
        let st = doc.statements().next().unwrap();
        assert!(st.is_not_action_allow());
        assert!(!st.is_full_admin());
    }

    #[test]
    fn glob_matching() {
        assert!(action_matches("s3:Get*", "s3:GetObject"));
        assert!(action_matches("IAM:passrole", "iam:PassRole"));
        assert!(action_matches("iam:Pass?ole", "iam:PassRole"));
        assert!(!action_matches("s3:Get*", "s3:PutObject"));
    }
}

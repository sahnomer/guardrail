//! Runs guardrail against the scenario catalog (`scenarios/security/public-exposure`
//! and `scenarios/security/federated-trust-and-context`) and checks that, for every variant,
//! the expected rule fires on the expected resource with the expected root cause (exposure path,
//! old slugs accepted as aliases), at the expected effective severity, cites the expected
//! evidence, and does not fire on the red-herring resources.

use std::path::{Path, PathBuf};

use chrono::{TimeZone, Utc};
use guardrail::engine::Severity;
use guardrail::report::Report;
use guardrail::{ScanOptions, scan};
use serde_json::Value;

fn scenario_dir() -> PathBuf {
    scenario("public-exposure")
}

fn scenario(id: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("scenarios/security")
        .join(id)
}

fn examples() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("examples")
}

fn run(paths: Vec<PathBuf>) -> Report {
    let mut opts = ScanOptions::new(paths);
    opts.now = Utc.with_ymd_and_hms(2026, 12, 10, 12, 0, 0).unwrap();
    scan(&opts).expect("scan succeeds")
}

fn variants(id: &str) -> Vec<String> {
    let text = std::fs::read_to_string(scenario(id).join("scenario.yaml")).unwrap();
    let doc: Value = yaml_serde::from_str(&text).unwrap();
    assert_eq!(doc["id"], id);
    assert!(
        doc["consumers"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c == "guardrail"),
        "guardrail must be listed as a consumer"
    );
    doc["variants"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v["id"].as_str().unwrap().to_string())
        .collect()
}

#[test]
fn every_variant_is_detected_with_the_right_exposure_path() {
    check_scenario("public-exposure", 5);
}

#[test]
fn federated_trust_and_context_variants_are_detected() {
    check_scenario("federated-trust-and-context", 6);
}

fn check_scenario(id: &str, min_variants: usize) {
    let variants = variants(id);
    assert!(variants.len() >= min_variants);
    for variant in variants {
        let dir = scenario(id).join("fixtures").join(&variant);
        let expected: Value =
            serde_json::from_str(&std::fs::read_to_string(dir.join("expected.json")).unwrap())
                .unwrap();
        assert_eq!(expected["variant"], variant.as_str());
        let rule = expected["detected_by"]["guardrail"]
            .as_str()
            .unwrap_or_else(|| panic!("{variant}: expected.json lacks detected_by.guardrail"));
        let cause = expected["root_cause_category"].as_str().unwrap();
        let affected: Vec<&str> = expected["affected_resources"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();

        let report = run(vec![dir.clone()]);
        assert!(
            report
                .inputs
                .iter()
                .all(|i| !i.path.ends_with("expected.json"))
        );

        let hits: Vec<_> = report
            .findings
            .iter()
            .filter(|f| f.rule_id == rule)
            .collect();
        let primary = hits
            .iter()
            .find(|f| f.cause_matches(cause) && f.resource_id == affected[0])
            .unwrap_or_else(|| {
                panic!(
                    "{variant}: no `{rule}` finding with cause `{cause}` on `{}`; got {:#?}",
                    affected[0],
                    hits.iter()
                        .map(|f| (&f.resource_id, &f.cause))
                        .collect::<Vec<_>>()
                )
            });
        match expected["expected_severity"].as_str() {
            Some(want) => assert_eq!(
                primary.severity.to_string(),
                want,
                "{variant}: effective severity ({:?})",
                primary.severity_reason
            ),
            None => assert!(
                primary.severity >= Severity::High,
                "{variant}: severity {}",
                primary.severity
            ),
        }

        // The rule must not fire on red-herring resources.
        for f in &hits {
            assert!(
                affected.contains(&f.resource_id.as_str()),
                "{variant}: `{rule}` also fired on red herring `{}` ({})",
                f.resource_id,
                f.cause
            );
        }

        // Every piece of evidence the ground truth requires must be cited.
        let text = format!(
            "{} {} {}",
            primary.message,
            primary.severity_reason.as_deref().unwrap_or_default(),
            primary
                .evidence
                .iter()
                .map(|e| format!("{}: {}", e.key, e.value))
                .collect::<Vec<_>>()
                .join(" ")
        )
        .to_lowercase();
        for needle in expected["must_cite_evidence"].as_array().unwrap() {
            let needle = needle.as_str().unwrap().to_lowercase();
            assert!(
                text.contains(&needle),
                "{variant}: finding does not cite `{needle}`:\n{text}"
            );
        }
    }
}

#[test]
fn ssh_variants_are_told_apart_by_cause() {
    let cause_for = |variant: &str| {
        run(vec![scenario_dir().join("fixtures").join(variant)])
            .findings
            .into_iter()
            .filter(|f| f.rule_id == "aws-ec2-admin-port-open")
            .map(|f| f.cause)
            .collect::<Vec<_>>()
    };
    assert_eq!(cause_for("ssh-open-to-world"), ["sg-world-cidr"]);
    assert_eq!(cause_for("ssh-open-via-broad-cidr"), ["sg-broad-cidr"]);
    assert_eq!(
        cause_for("ssh-open-via-prefix-list"),
        ["sg-world-prefix-list"]
    );
}

#[test]
fn s3_variants_are_told_apart_by_cause() {
    let causes = |variant: &str| {
        run(vec![scenario_dir().join("fixtures").join(variant)])
            .findings
            .into_iter()
            .filter(|f| f.rule_id == "aws-s3-public-bucket")
            .map(|f| f.cause)
            .collect::<Vec<_>>()
    };
    assert_eq!(causes("s3-public-via-policy"), ["s3-public-bucket-policy"]);
    assert_eq!(causes("s3-public-via-disabled-pab"), ["s3-public-acl"]);
}

#[test]
fn rds_exposure_is_critical_when_security_group_is_open() {
    let report = run(vec![
        scenario_dir().join("fixtures/rds-publicly-accessible"),
    ]);
    let f = report
        .findings
        .iter()
        .find(|f| f.rule_id == "aws-rds-public")
        .unwrap();
    assert_eq!(f.severity, Severity::Critical);
    assert!(f.evidence_value("reachable_from_internet").is_some());
}

#[test]
fn clean_baseline_has_no_high_findings() {
    let report = run(vec![examples().join("baseline")]);
    assert_eq!(
        report.inputs.len(),
        3,
        "plan, manifests and aws.json are all loaded"
    );
    let high: Vec<_> = report
        .findings
        .iter()
        .filter(|f| f.severity >= Severity::High)
        .map(|f| format!("{} {} {}", f.rule_id, f.resource_id, f.cause))
        .collect();
    assert!(high.is_empty(), "baseline has high findings: {high:#?}");
    assert!(report.summary().checks_passed > 30);
}

#[test]
fn insecure_example_trips_every_builtin_rule() {
    let report = run(vec![examples().join("insecure")]);
    let fired: std::collections::BTreeSet<&str> =
        report.findings.iter().map(|f| f.rule_id.as_str()).collect();
    let missing: Vec<&str> = report
        .rules
        .iter()
        .map(|r| r.id.as_str())
        .filter(|id| !fired.contains(id))
        .filter(|id| {
            ![
                "aws-s3-encryption",
                "aws-iam-user-keys-no-mfa",
                "waiver-expired",
            ]
            .contains(id)
        })
        .collect();
    assert!(missing.is_empty(), "rules that never fired: {missing:?}");
}

#[test]
fn old_cause_slugs_still_match() {
    let report = run(vec![
        scenario("federated-trust-and-context").join("fixtures/imdsv1-private"),
    ]);
    let f = report
        .findings
        .iter()
        .find(|f| f.rule_id == "aws-ec2-imdsv1")
        .unwrap();
    assert_eq!(f.cause, "ec2-imdsv1-enabled");
    assert!(f.cause_matches("imdsv1-enabled"));
    assert!(f.cause_aliases.iter().any(|a| a == "imdsv1-enabled"));
}

#[test]
fn imdsv1_severity_depends_on_exposure_context() {
    let imds = |variant: &str, context: bool| {
        let mut opts = ScanOptions::new(vec![
            scenario("federated-trust-and-context")
                .join("fixtures")
                .join(variant),
        ]);
        opts.now = Utc.with_ymd_and_hms(2026, 12, 10, 12, 0, 0).unwrap();
        opts.settings.context.escalate = context;
        let report = scan(&opts).unwrap();
        report
            .findings
            .into_iter()
            .find(|f| f.rule_id == "aws-ec2-imdsv1")
            .unwrap()
    };
    let exposed = imds("imdsv1-internet-facing", true);
    let private = imds("imdsv1-private", true);
    assert_eq!(exposed.base_severity, Severity::Medium);
    assert_eq!(exposed.severity, Severity::Critical);
    assert_eq!(private.base_severity, Severity::Medium);
    assert_eq!(private.severity, Severity::Medium);
    assert!(
        private
            .severity_reason
            .as_deref()
            .unwrap()
            .starts_with("not escalated")
    );
    // With the context layer off, both report the base severity.
    assert_eq!(
        imds("imdsv1-internet-facing", false).severity,
        Severity::Medium
    );
}

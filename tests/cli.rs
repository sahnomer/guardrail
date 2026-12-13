//! End-to-end tests of the `guardrail` binary: exit codes, output formats, waivers and Rego.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use serde_json::Value;

const NOW: &str = "2026-12-10T12:00:00Z";

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn guardrail(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_guardrail"))
        .current_dir(root())
        .args(args)
        .env("NO_COLOR", "1")
        .output()
        .expect("binary runs")
}

fn stdout(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}

#[test]
fn exit_codes_follow_fail_on() {
    let insecure = guardrail(&["scan", "examples/insecure", "--now", NOW]);
    assert_eq!(
        insecure.status.code(),
        Some(1),
        "high findings fail by default"
    );

    let none = guardrail(&[
        "scan",
        "examples/insecure",
        "--fail-on",
        "none",
        "--now",
        NOW,
    ]);
    assert_eq!(none.status.code(), Some(0));

    let baseline = guardrail(&[
        "scan",
        "examples/baseline",
        "--fail-on",
        "low",
        "--now",
        NOW,
    ]);
    assert_eq!(baseline.status.code(), Some(0), "{}", stdout(&baseline));

    let missing = guardrail(&["scan", "does/not/exist"]);
    assert_eq!(missing.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&missing.stderr).contains("does not exist"));
}

#[test]
fn json_output_carries_summary_inputs_and_hash() {
    let out = guardrail(&[
        "scan",
        "examples/insecure",
        "-f",
        "json",
        "--fail-on",
        "none",
        "--now",
        NOW,
    ]);
    let v: Value = serde_json::from_str(&stdout(&out)).expect("valid JSON");
    assert_eq!(v["tool"]["name"], "guardrail");
    assert_eq!(v["generated_at"], "2026-12-10T12:00:00Z");
    assert_eq!(v["input_hash"].as_str().unwrap().len(), 64);
    assert_eq!(v["inputs"].as_array().unwrap().len(), 2);
    assert!(v["summary"]["active"].as_u64().unwrap() > 20);
    let f = &v["findings"][0];
    for key in [
        "rule_id",
        "severity",
        "resource_id",
        "cause",
        "evidence",
        "remediation",
        "controls",
        "fingerprint",
    ] {
        assert!(!f[key].is_null(), "finding lacks {key}");
    }
}

#[test]
fn sarif_is_valid_for_code_scanning() {
    let out = guardrail(&[
        "scan",
        "examples/insecure",
        "-f",
        "sarif",
        "--fail-on",
        "none",
        "--now",
        NOW,
    ]);
    let v: Value = serde_json::from_str(&stdout(&out)).unwrap();
    assert_eq!(v["version"], "2.1.0");
    let run = &v["runs"][0];
    let rules = run["tool"]["driver"]["rules"].as_array().unwrap();
    assert!(
        rules
            .iter()
            .all(|r| r["properties"]["security-severity"].is_string())
    );
    let results = run["results"].as_array().unwrap();
    assert!(!results.is_empty());
    for r in results {
        let idx = r["ruleIndex"].as_u64().unwrap() as usize;
        assert_eq!(rules[idx]["id"], r["ruleId"]);
        let loc = &r["locations"][0]["physicalLocation"];
        assert!(
            loc["artifactLocation"]["uri"]
                .as_str()
                .unwrap()
                .starts_with("examples/insecure/")
        );
        assert!(r["partialFingerprints"]["guardrail/v1"].is_string());
    }
    // Terraform findings point at the resource_changes entry in the plan file.
    assert!(
        results.iter().any(
            |r| r["locations"][0]["physicalLocation"]["region"]["startLine"].as_u64() > Some(1)
        )
    );
}

#[test]
fn junit_and_evidence_reports_are_written() {
    let dir = tempfile::tempdir().unwrap();
    let junit = dir.path().join("junit.xml");
    let evidence = dir.path().join("evidence.md");
    let sarif = dir.path().join("out.sarif");
    let out = guardrail(&[
        "scan",
        "examples/insecure",
        "--waivers",
        "examples/waivers.yaml",
        "--report",
        &format!("junit={}", junit.display()),
        "--report",
        &format!("evidence={}", evidence.display()),
        "--report",
        &format!("sarif={}", sarif.display()),
        "--now",
        NOW,
    ]);
    assert_eq!(out.status.code(), Some(1));

    let xml = std::fs::read_to_string(&junit).unwrap();
    assert!(xml.starts_with("<?xml"));
    assert!(
        xml.contains("<testsuite name=\"aws-s3-public-bucket: S3 bucket is publicly accessible\"")
    );
    assert!(xml.contains("<failure type=\"critical\""));
    assert!(
        xml.contains("<skipped message=\"waived until 2027-03-31"),
        "active waiver shows as skipped"
    );

    let md = std::fs::read_to_string(&evidence).unwrap();
    assert!(md.contains("# Compliance Evidence Report"));
    assert!(md.contains("| Generated (UTC) | 2026-12-10T12:00:00Z |"));
    assert!(md.contains("Input hash (SHA-256)"));
    assert!(md.contains("## CIS Amazon Web Services Foundations Benchmark v3.0.0"));
    assert!(md.contains(
        "### 2.1.4 Ensure that S3 is configured with 'Block Public Access' enabled — FAIL"
    ));
    assert!(
        md.contains("NOT TESTED"),
        "controls without in-scope resources are marked not tested"
    );
    assert!(md.contains("RISK-142") && md.contains("Expired"));

    let s: Value = serde_json::from_str(&std::fs::read_to_string(&sarif).unwrap()).unwrap();
    let suppressed = s["runs"][0]["results"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|r| r.get("suppressions").is_some())
        .count();
    assert_eq!(
        suppressed, 1,
        "only the active waiver produces a SARIF suppression"
    );
}

#[test]
fn waivers_suppress_until_they_expire() {
    let only = "--only=aws-s3-public-bucket,k8s-host-access,waiver-expired";
    let json = |now: &str| -> Value {
        let out = guardrail(&[
            "scan",
            "examples/insecure",
            "-w",
            "examples/waivers.yaml",
            only,
            "-f",
            "json",
            "--fail-on",
            "none",
            "--now",
            now,
        ]);
        serde_json::from_str(&stdout(&out)).unwrap()
    };
    let before = json("2026-11-01T00:00:00Z");
    let waived = |v: &Value, rule: &str| {
        v["findings"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|f| f["rule_id"] == rule && f["waiver"]["expired"] == false)
            .count()
    };
    assert_eq!(waived(&before, "k8s-host-access"), 4);
    assert!(
        before["findings"]
            .as_array()
            .unwrap()
            .iter()
            .all(|f| f["rule_id"] != "waiver-expired")
    );

    let after = json(NOW);
    assert_eq!(
        waived(&after, "k8s-host-access"),
        0,
        "expired waiver stops suppressing"
    );
    let expired: Vec<_> = after["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["rule_id"] == "waiver-expired")
        .collect();
    assert_eq!(expired.len(), 1);
    assert_eq!(expired[0]["severity"], "high");
    assert_eq!(
        waived(&after, "aws-s3-public-bucket"),
        1,
        "RISK-142 is still valid"
    );
}

#[test]
fn rego_policies_extend_the_rule_set() {
    let out = guardrail(&[
        "scan",
        "examples/insecure",
        "-p",
        "policies",
        "--only",
        "org-*",
        "-f",
        "json",
        "--fail-on",
        "high",
        "--now",
        NOW,
    ]);
    assert_eq!(
        out.status.code(),
        Some(1),
        "org-k8s-trusted-registry is high severity"
    );
    let v: Value = serde_json::from_str(&stdout(&out)).unwrap();
    let rules: Vec<&str> = v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["rule_id"].as_str().unwrap())
        .collect();
    assert!(rules.contains(&"org-require-owner-tag"));
    assert!(rules.contains(&"org-k8s-trusted-registry"));
    let reg = v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["rule_id"] == "org-k8s-trusted-registry")
        .unwrap();
    assert_eq!(reg["resource_id"], "DaemonSet/monitoring/node-agent");
    assert_eq!(reg["controls"][0]["framework"], "iso27001");

    let baseline = guardrail(&[
        "scan",
        "examples/baseline",
        "-p",
        "policies",
        "--fail-on",
        "high",
        "--now",
        NOW,
    ]);
    assert_eq!(baseline.status.code(), Some(0), "{}", stdout(&baseline));
}

#[test]
fn rules_and_explain_commands() {
    let out = guardrail(&["rules"]);
    assert!(out.status.success());
    let table = stdout(&out);
    assert!(table.contains("aws-s3-public-bucket"));
    assert!(table.contains("k8s-network-policy-missing"));

    let json = guardrail(&["rules", "--format", "json", "-p", "policies"]);
    let v: Value = serde_json::from_str(&stdout(&json)).unwrap();
    assert!(
        v.as_array()
            .unwrap()
            .iter()
            .any(|r| r["id"] == "org-require-owner-tag" && r["source"]["kind"] == "rego")
    );

    let explain = guardrail(&["explain", "aws-ec2-admin-port-open"]);
    let text = stdout(&explain);
    assert!(text.contains("aws_vpc_security_group_ingress_rule"));
    assert!(text.contains("cis-aws 5.2"));

    assert_eq!(guardrail(&["explain", "nope"]).status.code(), Some(2));
}

#[test]
fn ci_examples_exist() {
    for f in [
        "examples/ci/github-actions.yml",
        "examples/ci/pre-commit-config.yaml",
        ".pre-commit-hooks.yaml",
    ] {
        assert!(Path::new(&root().join(f)).exists(), "{f} missing");
    }
}

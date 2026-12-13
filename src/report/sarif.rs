//! SARIF 2.1.0 output for GitHub code scanning and other SARIF consumers.

use serde_json::{Value, json};

use super::{INFORMATION_URI, Report};

pub const SARIF_SCHEMA: &str = "https://json.schemastore.org/sarif-2.1.0.json";

pub fn render(report: &Report) -> serde_json::Result<String> {
    serde_json::to_string_pretty(&to_value(report))
}

pub fn to_value(report: &Report) -> Value {
    let rules: Vec<Value> = report
        .rules
        .iter()
        .map(|r| {
            let mut help_md = format!("{}\n\n**Remediation:** {}", r.rationale, r.remediation.summary);
            if let Some(tf) = &r.remediation.terraform {
                help_md.push_str(&format!("\n\n```hcl\n{tf}\n```"));
            }
            if let Some(k8s) = &r.remediation.kubernetes {
                help_md.push_str(&format!("\n\n```yaml\n{k8s}\n```"));
            }
            let mut tags = vec!["security".to_string()];
            tags.extend(r.controls.iter().map(|c| format!("{}:{}", c.framework, c.id)));
            json!({
                "id": r.id,
                "name": pascal(&r.id),
                "shortDescription": { "text": r.title },
                "fullDescription": { "text": r.rationale },
                "help": { "text": r.remediation.summary, "markdown": help_md },
                "helpUri": r.references.first().cloned().unwrap_or_else(|| INFORMATION_URI.to_string()),
                "defaultConfiguration": { "level": r.severity.sarif_level() },
                "properties": {
                    "tags": tags,
                    "precision": "high",
                    "problem.severity": r.severity.sarif_level(),
                    "security-severity": r.severity.security_severity(),
                }
            })
        })
        .collect();

    let fallback_uri = report
        .inputs
        .first()
        .map(|i| i.path.clone())
        .unwrap_or_else(|| ".".to_string());

    let results: Vec<Value> = report
        .findings
        .iter()
        .map(|f| {
            let rule_index = report.rules.iter().position(|r| r.id == f.rule_id);
            let uri = if f.location.file.is_empty() {
                fallback_uri.clone()
            } else {
                f.location.file.clone()
            };
            let mut physical = json!({ "artifactLocation": { "uri": uri } });
            if let Some(line) = f.location.line {
                physical["region"] = json!({ "startLine": line });
            }
            let evidence: Vec<String> = f
                .evidence
                .iter()
                .map(|e| format!("{}: {}", e.key, e.value))
                .collect();
            let mut text = format!("{} [{}] {}", f.resource_id, f.cause, f.message);
            if !evidence.is_empty() {
                text.push_str(&format!(" ({})", evidence.join("; ")));
            }
            let mut result = json!({
                "ruleId": f.rule_id,
                "level": f.severity.sarif_level(),
                "message": { "text": text },
                "locations": [{
                    "physicalLocation": physical,
                    "logicalLocations": [{ "fullyQualifiedName": f.resource_id, "kind": "resource" }]
                }],
                "partialFingerprints": { "guardrail/v1": f.fingerprint },
                "properties": {
                    "cause": f.cause,
                    "causeAliases": f.cause_aliases,
                    "severity": f.severity.as_str(),
                    "baseSeverity": f.base_severity.as_str(),
                    "severityReason": f.severity_reason,
                    "resourceType": f.resource_type,
                    "origin": f.origin,
                }
            });
            if let Some(idx) = rule_index {
                result["ruleIndex"] = json!(idx);
            }
            if let Some(w) = f.waiver.as_ref().filter(|w| !w.expired) {
                result["suppressions"] = json!([{
                    "kind": "external",
                    "status": "accepted",
                    "justification": format!("{} (waiver {}, expires {})", w.justification, w.waiver, w.expires),
                }]);
            }
            result
        })
        .collect();

    json!({
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": report.tool.name,
                    "version": report.tool.version,
                    "semanticVersion": report.tool.version,
                    "informationUri": INFORMATION_URI,
                    "rules": rules,
                }
            },
            "automationDetails": { "id": format!("guardrail/{}", report.input_hash) },
            "invocations": [{
                "executionSuccessful": true,
                "endTimeUtc": report.generated_at.to_rfc3339(),
            }],
            "results": results,
        }]
    })
}

fn pascal(id: &str) -> String {
    id.split(['-', '.', '_'])
        .filter(|s| !s.is_empty())
        .map(|s| {
            let mut c = s.chars();
            c.next()
                .map(|f| f.to_uppercase().collect::<String>() + c.as_str())
                .unwrap_or_default()
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::pascal;

    #[test]
    fn pascal_case_rule_names() {
        assert_eq!(pascal("aws-s3-public-bucket"), "AwsS3PublicBucket");
    }
}

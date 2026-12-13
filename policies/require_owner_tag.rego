# Organisation policy: taggable AWS resources must carry an `owner` tag.
#
# Shows the guardrail Rego contract: `metadata` describes the rule (id, severity, controls,
# resource_types) and `deny` yields objects with `resource`, `msg` and optional `cause`/`evidence`.
package guardrail.require_owner_tag

import rego.v1

metadata := {
	"id": "org-require-owner-tag",
	"title": "AWS resources must carry an owner tag",
	"severity": "low",
	"rationale": "Ownership tags route incidents and cost reports to the right team; untagged resources become orphaned spend and unowned risk.",
	"remediation": "Add tags = { owner = \"<team>\" } (or set default_tags in the AWS provider block).",
	"resource_types": ["aws_s3_bucket", "aws_instance", "aws_db_instance", "aws_eks_cluster"],
	"controls": {"soc2": ["CC8.1"], "iso27001": ["A.8.9"]},
}

deny contains v if {
	some r in input.resources
	r.type in metadata.resource_types
	r.origin.kind == "terraform"
	not has_owner(r.raw)
	v := {
		"resource": r.id,
		"msg": sprintf("%s '%s' has no owner tag", [r.type, r.name]),
		"cause": "missing-owner-tag",
		"evidence": {"tags": sprintf("%v", [object.get(r.raw, "tags", null)])},
	}
}

has_owner(raw) if raw.tags.owner != ""

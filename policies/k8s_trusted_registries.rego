# Supply-chain policy: workloads may only pull images from approved registries.
package guardrail.k8s_trusted_registries

import rego.v1

metadata := {
	"id": "org-k8s-trusted-registry",
	"title": "Container images must come from an approved registry",
	"severity": "high",
	"rationale": "Images from arbitrary registries bypass vulnerability scanning and provenance checks.",
	"remediation": {
		"summary": "Mirror the image into ECR (or another approved registry) and reference it from there.",
		"kubernetes": "image: 123456789012.dkr.ecr.us-east-1.amazonaws.com/team/app:1.2.3",
	},
	"resource_types": ["k8s:Deployment", "k8s:StatefulSet", "k8s:DaemonSet", "k8s:Job", "k8s:CronJob", "k8s:Pod"],
	"controls": {"soc2": ["CC8.1"], "iso27001": ["A.8.19"]},
}

approved_prefixes := [
	"123456789012.dkr.ecr.us-east-1.amazonaws.com/",
	"public.ecr.aws/",
	"ghcr.io/acme/",
]

deny contains v if {
	some r in input.resources
	r.type in metadata.resource_types
	some c in r.spec.containers
	not approved(c.image)
	v := {
		"resource": r.id,
		"msg": sprintf("container '%s' uses image %s from an unapproved registry", [c.name, c.image]),
		"cause": "untrusted-registry",
		"evidence": {"container": c.name, "image": c.image},
	}
}

approved(image) if {
	some p in approved_prefixes
	startswith(image, p)
}

//! Stable root-cause (`cause`) slugs and their aliases.
//!
//! Every finding carries a `cause` slug naming *why* the symptom exists. The slugs are a public
//! contract: the shared scenario catalog (`scenarios/**/expected.json`, field
//! `root_cause_category`) and other tools built on the catalog match them exactly. Never rename a
//! slug in place. When a better name appears in the shared vocabulary, make the new name canonical
//! and keep the old one as an alias, so ground truth written either way still matches.
//!
//! - `aliases`: other spellings of the *same* cause (renames). They are unique across the table.
//! - `broader`: wider categories that this cause is an instance of (e.g. `host-network` is a kind
//!   of `host-namespaces`). Several causes may share a broader slug.
//!
//! Findings expose both lists as `cause_aliases`, so a consumer can accept a finding when the
//! expected slug equals `cause` or any entry of `cause_aliases`. Run `guardrail causes` to print
//! the table.

use serde::Serialize;

#[derive(Debug, Clone, Copy, Serialize)]
pub struct CauseInfo {
    pub slug: &'static str,
    #[serde(skip_serializing_if = "<[_]>::is_empty")]
    pub aliases: &'static [&'static str],
    #[serde(skip_serializing_if = "<[_]>::is_empty")]
    pub broader: &'static [&'static str],
    pub description: &'static str,
}

macro_rules! causes {
    ($( $slug:literal $([aliases: $($a:literal),*])? $([broader: $($b:literal),*])? => $desc:literal; )*) => {
        /// Every cause slug guardrail's built-in rules emit.
        pub const CAUSES: &[CauseInfo] = &[$(CauseInfo {
            slug: $slug,
            aliases: &[$($($a),*)?],
            broader: &[$($($b),*)?],
            description: $desc,
        }),*];
    };
}

causes! {
    // --- S3 ---------------------------------------------------------------------------------
    "s3-public-bucket-policy" => "Bucket policy allows Principal \"*\" without a scoping condition";
    "s3-public-acl" => "Bucket ACL grants AllUsers/AuthenticatedUsers (or a public canned ACL)";
    "s3-public-object-acl" => "An object managed alongside the bucket has a public ACL";
    "s3-account-pab-disabled" => "Account-level Block Public Access is (partly) off";
    "s3-pab-not-configured" => "Neither the bucket nor the account has Block Public Access";
    "s3-pab-missing-account-disabled" => "No bucket-level block and the account-level block is off";
    "s3-pab-disabled" => "Bucket-level Block Public Access is fully off";
    "s3-pab-partially-disabled" => "Some Block Public Access settings are off";
    "s3-default-encryption-not-configured" => "No explicit default encryption (SSE-S3 applies)";
    // --- Network ----------------------------------------------------------------------------
    "sg-world-cidr" [broader: "security-group-misconfiguration"] => "Security group admits 0.0.0.0/0 or ::/0 directly";
    "sg-broad-cidr" [broader: "security-group-misconfiguration"] => "Security group admits a CIDR (or set of CIDRs) that covers most or all of the internet";
    "sg-world-prefix-list" [broader: "security-group-misconfiguration"] => "Security group references a managed prefix list that contains a world CIDR";
    "sg-app-port-open" [broader: "security-group-misconfiguration"] => "Security group admits the internet on an application port, bypassing the load balancer";
    "rds-publicly-accessible" => "RDS instance is publicly accessible";
    "eks-public-endpoint-unrestricted" [aliases: "eks-public-endpoint"] => "EKS API endpoint is public without a CIDR allow-list";
    // --- Compute ----------------------------------------------------------------------------
    "ec2-imdsv1-enabled" [aliases: "imdsv1-enabled"] => "Instance or launch template explicitly allows IMDSv1 (http_tokens = optional)";
    "ec2-imdsv1-not-enforced" [aliases: "imdsv1-not-enforced"] [broader: "ec2-imdsv1-enabled"] => "IMDSv2 is not required (metadata_options unset; provider default allows IMDSv1)";
    "ec2-user-data-secret" [aliases: "user-data-secret"] [broader: "secret-in-plaintext"] => "EC2 user data contains a credential in plaintext (readable through IMDS)";
    "ebs-default-encryption-disabled" => "EBS encryption by default is off in the region";
    "ebs-volume-unencrypted" => "EBS volume is not encrypted";
    "ebs-root-volume-unencrypted" => "Instance root block device is not encrypted";
    "rds-storage-unencrypted" => "RDS storage is not encrypted at rest";
    // --- CloudTrail -------------------------------------------------------------------------
    "cloudtrail-no-trail" => "No CloudTrail trail exists";
    "cloudtrail-no-multi-region-trail" => "No logging multi-region trail exists";
    "cloudtrail-logging-disabled" => "Trail exists but logging is stopped";
    "cloudtrail-single-region" => "Trail records only its home region";
    "cloudtrail-log-validation-disabled" => "Trail does not validate log file integrity";
    // --- IAM permissions --------------------------------------------------------------------
    "iam-wildcard-admin-policy" => "Customer-managed policy grants \"*\" on \"*\"";
    "iam-wildcard-inline-policy" => "Inline policy grants \"*\" on \"*\"";
    "iam-admin-managed-policy-attached" => "AWS-managed AdministratorAccess (or equivalent) is attached";
    "iam-notaction-allow" => "Allow + NotAction on \"*\" grants everything except a short list";
    "iam-passrole-wildcard" => "iam:PassRole on every role";
    "iam-user-access-key-no-mfa" => "IAM user has active access keys and no MFA device";
    // --- IAM trust (who can assume a role) --------------------------------------------------
    "iam-oidc-trust-missing-subject-condition" [aliases: "iam-oidc-trust-without-sub", "oidc-trust-missing-sub"] [broader: "iam-federated-trust-too-broad"] => "Web-identity (OIDC) trust has no positive subject (sub) condition, so any identity of the issuer can assume the role";
    "iam-oidc-trust-no-conditions" [aliases: "iam-federated-trust-no-conditions"] [broader: "iam-oidc-trust-missing-subject-condition", "iam-federated-trust-too-broad"] => "sts:AssumeRoleWithWebIdentity is granted to a Federated principal with no Condition at all";
    "iam-oidc-trust-wildcard-subject" [aliases: "iam-oidc-trust-wildcard-sub"] [broader: "iam-federated-trust-too-broad"] => "The subject condition is a wildcard covering other organisations/tenants (e.g. repo:*, project_path:*, system:serviceaccount:*)";
    "iam-oidc-trust-broad-subject" [aliases: "iam-oidc-trust-org-wide-subject"] [broader: "iam-federated-trust-too-broad"] => "The subject condition admits every repository/project/workspace/service account of one organisation";
    "iam-oidc-trust-subject-not-allowed" [broader: "iam-federated-trust-too-broad"] => "A trusted subject is outside the configured allow-list (oidc.allowed_subjects)";
    "iam-oidc-trust-missing-audience-condition" [broader: "iam-federated-trust-too-broad"] => "Trust in a multi-tenant identity provider (Cognito, Google) does not pin the audience to your app";
    "iam-oidc-trust-literal-wildcard" => "StringEquals compares a value containing '*' literally; the trust never matches (StringLike was probably intended)";
    "iam-role-trust-public" [aliases: "iam-role-trust-any-principal"] => "Role trust policy allows any AWS principal (\"*\") without an org/account condition";
    "iam-cross-account-trust-no-external-id" [aliases: "confused-deputy"] => "Role trusts another AWS account without sts:ExternalId or an organisation condition (confused deputy)";
    // --- Kubernetes -------------------------------------------------------------------------
    "privileged-container" => "Container runs privileged";
    "host-network" [broader: "host-namespaces"] => "Pod shares the host network namespace";
    "host-pid" [broader: "host-namespaces"] => "Pod shares the host PID namespace";
    "host-ipc" [broader: "host-namespaces"] => "Pod shares the host IPC namespace";
    "host-path-volume" => "Pod mounts a hostPath volume";
    "run-as-uid-0" [broader: "run-as-root"] => "Container runs as UID 0";
    "run-as-non-root-not-set" [broader: "run-as-root"] => "Neither runAsNonRoot nor a non-zero runAsUser is set";
    "missing-memory-limit" => "Container has no memory limit";
    "missing-cpu-limit" => "Container has no CPU limit";
    "image-latest-tag" [aliases: "latest-image-tag"] => "Image uses the mutable :latest tag";
    "image-untagged" [broader: "latest-image-tag"] => "Image has no tag (implies :latest)";
    "env-secret-literal" [broader: "secret-in-plaintext"] => "Secret-looking literal in a container environment variable";
    "env-aws-access-key" [broader: "secret-in-plaintext"] => "AWS access key id literal in a container environment variable";
    "namespace-no-network-policy" => "Namespace with workloads has no NetworkPolicy";
}

/// Look up a slug (canonical or alias), case-insensitively.
pub fn lookup(slug: &str) -> Option<&'static CauseInfo> {
    let s = slug.trim().to_ascii_lowercase();
    CAUSES
        .iter()
        .find(|c| c.slug == s || c.aliases.contains(&s.as_str()))
}

/// Canonical slug for `slug` (itself when unknown, e.g. a Rego policy's own cause).
pub fn canonical(slug: &str) -> String {
    lookup(slug)
        .map(|c| c.slug.to_string())
        .unwrap_or_else(|| slug.to_string())
}

/// Other slugs a finding with cause `slug` answers to: its aliases, then broader categories.
pub fn alternatives(slug: &str) -> Vec<String> {
    lookup(slug)
        .map(|c| {
            c.aliases
                .iter()
                .chain(c.broader)
                .map(|s| s.to_string())
                .collect()
        })
        .unwrap_or_default()
}

/// Does a finding with cause `cause` match the expected slug (exactly, by alias or by a broader
/// category)?
pub fn matches(cause: &str, expected: &str) -> bool {
    let e = expected.trim().to_ascii_lowercase();
    cause.eq_ignore_ascii_case(&e) || alternatives(cause).contains(&e)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn slugs_and_aliases_are_unique() {
        let mut seen = HashSet::new();
        for c in CAUSES {
            assert!(seen.insert(c.slug), "duplicate slug {}", c.slug);
            for a in c.aliases {
                assert!(seen.insert(a), "alias {a} collides");
            }
        }
    }

    #[test]
    fn renamed_slugs_still_match() {
        assert_eq!(canonical("imdsv1-enabled"), "ec2-imdsv1-enabled");
        assert!(matches("ec2-imdsv1-enabled", "imdsv1-enabled"));
        assert!(matches("ec2-imdsv1-enabled", "EC2-IMDSV1-ENABLED"));
        assert!(matches(
            "iam-oidc-trust-no-conditions",
            "iam-oidc-trust-missing-subject-condition"
        ));
        assert!(!matches("ec2-imdsv1-enabled", "s3-public-acl"));
        assert_eq!(canonical("org-custom-cause"), "org-custom-cause");
    }

    #[test]
    fn every_emitted_slug_is_registered() {
        // Scan rule sources for `"<slug>"` literals passed to Violation::new / ::for_id.
        let src = [
            include_str!("rules/aws/s3.rs"),
            include_str!("rules/aws/network.rs"),
            include_str!("rules/aws/compute.rs"),
            include_str!("rules/aws/iam.rs"),
            include_str!("rules/aws/trust.rs"),
            include_str!("rules/k8s/mod.rs"),
            include_str!("rules/net.rs"),
        ]
        .join("\n");
        for c in CAUSES {
            assert!(
                src.contains(&format!("\"{}\"", c.slug)),
                "{} is registered but never emitted",
                c.slug
            );
        }
    }
}

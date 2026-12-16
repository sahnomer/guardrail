# guardrail

**Policy-as-code for Terraform plans, Kubernetes manifests and live AWS posture, with audit-ready compliance evidence.**

Security and compliance overhead is the DevOps pain people report most often in 2026 surveys, and much
of it is still done by hand: screenshots for auditors, spreadsheets of exceptions, and a reviewer
squinting at a Terraform diff. guardrail checks infrastructure **before deploy** (Terraform plan JSON,
Helm/Kustomize-rendered YAML) and **after deploy** (live AWS posture). It then writes the evidence
an auditor asks for: per-control pass/fail, a timestamp, input hashes, the tool version and the
exceptions in force.

```text
$ guardrail scan scenarios/security/public-exposure/fixtures/ssh-open-via-prefix-list
HIGH     aws-ec2-admin-port-open Security group exposes an administrative or database port to the internet
         resource: aws_security_group.jump  .../terraform-plan.json:285
         cause:    sg-world-prefix-list
         Security group 'jump-host-sg' allows SSH 22/tcp from the internet via managed prefix list
         aws_ec2_managed_prefix_list.admin_ips containing 0.0.0.0/0
           exposure_path: managed prefix list aws_ec2_managed_prefix_list.admin_ips containing 0.0.0.0/0
           rule_source: aws_vpc_security_group_ingress_rule.jump_ssh
         fix: Remove the internet-facing rule. Use SSM Session Manager ... If a prefix list is the cause,
              fix the prefix list entries (they may be shared with other groups).
         controls: cis-aws 5.2, cis-aws 5.3, iso27001 A.8.20, iso27001 A.8.22, soc2 CC6.6
```

## Core idea: one symptom, many root causes

"The bucket is public" or "port 22 is open to the world" is a symptom. Each one has several root
causes, and each cause needs a different fix. A tool that only knows one shape gives you false
confidence. guardrail tells you which **exposure path** is responsible: every finding has a stable
`cause` slug, and its evidence names the input element at fault.

| Symptom | Causes guardrail distinguishes (`cause`) |
|---|---|
| S3 bucket is public | `s3-public-bucket-policy` (Principal `"*"` with no scoping condition) · `s3-public-acl` (AllUsers/AuthenticatedUsers grant or canned ACL) · `s3-public-object-acl` (object ACLs). Each path is reported only if Block Public Access fails to stop it, and the finding says which level (bucket/account) was off |
| Admin/DB port open to the internet | `sg-world-cidr` (direct `0.0.0.0/0` / `::/0`) · `sg-broad-cidr` (`0.0.0.0/1`, or several CIDRs that **together** cover the internet) · `sg-world-prefix-list` (a referenced managed prefix list that contains them) |
| Application port open to the internet | `sg-app-port-open` (any other TCP port except 80/443, e.g. a container port meant for the load balancer only) |
| Database reachable from the internet | `rds-publicly-accessible`, raised to **critical** when an attached security group also admits the internet on the DB port |
| Someone has admin | `iam-wildcard-admin-policy` · `iam-wildcard-inline-policy` · `iam-admin-managed-policy-attached` (AWS `AdministratorAccess`) · `iam-notaction-allow` (`Allow` + `NotAction` on `*`) |
| Block Public Access missing | `s3-account-pab-disabled` · `s3-pab-not-configured` · `s3-pab-missing-account-disabled` · `s3-pab-disabled` · `s3-pab-partially-disabled` |
| Role assumable by the wrong workload (OIDC/federated trust) | `iam-oidc-trust-no-conditions` (no `Condition` at all) · `iam-oidc-trust-missing-subject-condition` (no positive `<issuer>:sub` check, e.g. only `aud`, which is the same constant for every customer of a multi-tenant issuer) · `iam-oidc-trust-wildcard-subject` (`repo:*`, `project_path:*/x`, `system:serviceaccount:*:sa`, `organization:*`) · `iam-oidc-trust-broad-subject` (whole org/group, `repo:org/*`) · `iam-oidc-trust-subject-not-allowed` (outside your allow-list) · `iam-oidc-trust-missing-audience-condition` (Cognito/Google/Facebook/Amazon) · `iam-oidc-trust-literal-wildcard` (`*` inside `StringEquals`, which never matches) · `iam-role-trust-public` (`Principal: "*"`) |
| Role assumable from another AWS account | `iam-cross-account-trust-no-external-id` (confused deputy: neither `sts:ExternalId` nor `aws:PrincipalOrgID` is required) |
| Instance metadata credentials | `ec2-imdsv1-enabled` (`http_tokens = optional`) · `ec2-imdsv1-not-enforced` (unset on a launch template/instance) · `ec2-user-data-secret` (credential readable by anyone who reaches IMDS) |
| CloudTrail gap | `cloudtrail-no-trail` · `cloudtrail-no-multi-region-trail` · `cloudtrail-logging-disabled` · `cloudtrail-single-region` · `cloudtrail-log-validation-disabled` |

Rules also avoid well-known false positives:

- A `Deny` statement with `Principal: "*"` (e.g. `DenyInsecureTransport`) never makes a bucket public.
- `Principal: {"AWS": "*"}` scoped by `aws:SourceVpce`, `aws:PrincipalOrgID` and similar conditions is not public. `aws:SourceIp: 0.0.0.0/0` still is.
- An `AllUsers` ACL grant does nothing when `BucketOwnerEnforced` or `IgnorePublicAcls` is in effect.
- Since April 2023, S3 creates new buckets with Block Public Access on and ACLs disabled. guardrail models these defaults, so a brand-new bucket is not flagged for settings it will in fact have.
- Since January 2023, S3 encrypts every bucket with SSE-S3 by default. "No encryption configuration" is therefore reported as *low* ("no customer-managed key"), not as "data stored in plaintext".
- Values that Terraform only knows after apply (`after_unknown`) are never treated as insecure. A trust policy rendered by an `aws_iam_policy_document` whose read is deferred to apply is reconstructed from the planned `statement` blocks (or the configuration), so the conditions are still checked; an unknown provider ARN does not hide them (the issuer is inferred from the condition keys).
- A negated condition (`StringNotEquals ...:sub`) does not pin the subject, and `StringEquals` with `*` is a literal string, not a wildcard. `StringLike` with a wildcard after the owner (`repo:acme/app:*`) is repo-wide and accepted; a wildcard in the owner/org/namespace part is not.
- A condition counts as a restriction only if it really restricts. `ForAllValues:` and `...IfExists` operators also match when the key is **absent** from the request, so without a `Null: false` check they are not a restriction; neither are negated operators or a bare `*`.
- `iam:PassRole` on `*` is judged by `iam:PassedToService`: unrestricted is *high*, limited to services that run your code (EC2, Lambda, ECS, ...) is *medium*, limited to other services is *low*.
- Only live posture can prove that something is *absent* (e.g. "no CloudTrail trail"). A Terraform plan only shows what it manages.

## Cause slugs and aliases

Cause slugs are a shared vocabulary with other tools built against the same scenario catalog (scenario `root_cause_category`).
[`src/causes.rs`](src/causes.rs) registers every slug guardrail emits with its **aliases** (older or
other-tool names, e.g. `imdsv1-enabled` for `ec2-imdsv1-enabled`, `eks-public-endpoint` for
`eks-public-endpoint-unrestricted`) and **broader** categories (e.g. `sg-world-cidr` is a
`security-group-misconfiguration`). Findings carry `cause` (canonical) plus `cause_aliases`
(JSON, SARIF `causeAliases`, and `cause: X (also: ...)` in the terminal), so a consumer that expects
either name matches. `guardrail causes [--format json]` lists the table; a unit test fails if a
rule emits an unregistered slug.

## Exposure context: base vs effective severity

A rule's severity is the **base** severity: the risk of the setting on its own. The context layer
([`src/context.rs`](src/context.rs)) then looks at what surrounds the resource and may raise it to an
**effective** severity. Every adjusted finding shows both and a one-line reason
(`severity: medium -> critical: ...`; JSON `base_severity`, `severity`, `severity_reason`; SARIF
`baseSeverity`/`severityReason`) plus the evidence it used (`internet_exposure`, `instance_role`,
`role_permissions`). Severities are only ever raised, never lowered, and the layer can be turned off
with `--no-context` or `context.escalate: false`.

| Cause class | Escalation | Raised by |
|---|---|---|
| `ec2-imdsv1-*` (SSRF -> instance credentials) | +1 if the host is internet-facing or likely so; +1 more if its instance role can read data broadly, write, or is admin | exposure + role |
| `ec2-user-data-secret` | +1 if the host is internet-facing or likely so | exposure |
| `iam-oidc-trust-*`, `iam-role-trust-public` | +1 if the role can write or is admin | role |

**Exposure** is derived from the inputs and stated as `internet-facing` (proven), `likely`
(suggestive), `unknown` or `not exposed`:

- proven: behind an internet-facing ALB/NLB/CLB (launch template -> ASG -> target group -> listener -> LB, or direct target registration) or a public IP / EIP in a subnet whose route table sends `0.0.0.0/0` to an internet gateway;
- likely: an attached security group admits `0.0.0.0/0`/`::/0` on any port, `associate_public_ip_address`/`map_public_ip_on_launch`, or an explicit `exposure`/`tier`/`zone` tag (`internet`, `public`, `dmz`) when subnets are not in the inputs;
- blockers (reported when not escalating): private subnets (default route via NAT or none), internal load balancers only.

**Role privilege** comes from the instance profile's role (or the trusted role) and its inline,
customer-managed and AWS-managed policies (by name): `read-only` < `reads data broadly`
(`s3:GetObject`, `secretsmanager:GetSecretValue`, `ssm:GetParameter*`, `kms:Decrypt`, ... on `*`) <
`can write` < `admin`. Telemetry actions (`logs:PutLogEvents`, `ssmmessages:*`, ...) do not count.

## Architecture

```mermaid
flowchart LR
    subgraph Inputs
        TF["Terraform plan JSON<br/>terraform show -json"]
        K8S["Kubernetes YAML<br/>plain · helm template · kustomize build · List"]
        AWS["AwsPosture trait<br/>FixturePosture (aws.json) · live SDK impl (roadmap)"]
    end

    subgraph Normalise["Normalise (input/)"]
        TFL["terraform.rs<br/>joins companions via<br/>configuration references"]
        K8L["kubernetes.rs<br/>multi-doc split, helm # Source"]
        AWL["aws::collect<br/>real API response shapes"]
    end

    TF --> TFL
    K8S --> K8L
    AWS --> AWL
    TFL & K8L & AWL --> INV[("Inventory<br/>typed Spec + raw attrs")]

    subgraph Engine["Policy engine (engine/)"]
        BR["Built-in rules (Rust)<br/>Rule trait"]
        RG["User policies (Rego)<br/>regorus interpreter"]
        CT["Control catalog<br/>data/controls.yaml"]
        WV["Waivers<br/>justification + expiry"]
    end

    INV --> BR & RG
    BR & RG --> FIND["Findings<br/>rule · cause · evidence · fix"]
    CT --> FIND
    WV --> FIND
    FIND --> REP[Report]

    REP --> T[Terminal]
    REP --> J[JSON]
    REP --> S["SARIF 2.1.0<br/>GitHub code scanning"]
    REP --> U["JUnit XML<br/>CI test results"]
    REP --> E["Markdown evidence<br/>grouped by control"]
```

Design notes:

- **One model, many inputs.** Every loader produces the same typed `Spec` variants (`S3Bucket`, `SecurityGroup`, `RdsInstance`, `IamPolicy`, `K8sWorkload`, ...). One AWS rule therefore covers a Terraform plan *and* a live account.
- **Joins are done once, in the loader.** AWS provider v4+ splits a bucket across `aws_s3_bucket`, `_policy`, `_acl`, `_public_access_block`, `_ownership_controls` and `_server_side_encryption_configuration`. At plan time their `bucket` argument is usually unknown. The loader resolves these joins (and SG rule → group → prefix list, RDS → SG, attachment → policy) through the plan's `configuration` expression references, the same way Terraform builds its dependency graph. `count`/`for_each` instances are paired by key.
- **Rules are small and pure.** A rule is metadata plus a function `(&Inventory, &mut Outcome)`. It records which resources it *evaluated*, not only which ones failed. That is what lets the evidence report tell PASS apart from NOT TESTED.
- **Extensible without touching core code.** Drop a `.rego` file into a policy directory. Rust rules implement the `Rule` trait. Control mappings live in a data file that you can overlay with `--controls`.

## Quickstart

```bash
cd guardrail
cargo build --release

# Pre-deploy: a Terraform plan plus Helm-rendered manifests (exit 1: high findings present)
./target/release/guardrail scan examples/insecure

# Clean reference: plan + manifests + live-posture snapshot -> no findings, exit 0
./target/release/guardrail scan examples/baseline

# Post-deploy: capture a read-only snapshot of a real account, then scan it
#   python3 scripts/collect-aws-snapshot.py --region eu-central-1 -o /tmp/aws.json && ./target/release/guardrail scan --aws-fixture /tmp/aws.json
# Post-deploy: live AWS posture snapshot (real API response shapes)
./target/release/guardrail scan --aws-fixture scenarios/security/public-exposure/fixtures/s3-public-via-disabled-pab/aws.json

# Everything at once: org Rego policies, waivers, and all report formats
./target/release/guardrail scan examples/insecure \
  --policy policies/ --waivers examples/waivers.yaml \
  --report sarif=guardrail.sarif --report junit=junit.xml \
  --report evidence=evidence.md --report json=guardrail.json

./target/release/guardrail rules                         # rule catalogue
./target/release/guardrail explain aws-s3-public-bucket  # rationale, fix snippet, controls
```

Producing inputs:

```bash
terraform plan -out plan.out && terraform show -json plan.out | jq . > plan.json   # jq: line numbers in SARIF
helm template my-release ./chart --namespace prod > rendered.yaml
kustomize build overlays/prod > rendered.yaml
```

### CLI

| Flag | Meaning |
|---|---|
| `scan [PATHS]...` | Files or directories. Each file is sniffed: plan JSON (`resource_changes`), manifests (`apiVersion`/`kind`), `aws.json` (`service:Operation` keys). Anything else is ignored |
| `--aws-fixture FILE` | Force a file to be read as an AWS posture snapshot |
| `-p, --policy PATH` | Rego policy file/dir (repeatable) |
| `-w, --waivers FILE` | Waivers YAML |
| `--controls FILE` | Extra/overriding control mappings |
| `--only`, `--skip` | Rule id lists, globs allowed (`--only 'aws-s3-*,org-*'`) |
| `-f, --format` | `terminal` (default), `json`, `sarif`, `junit`, `evidence` |
| `--report FORMAT=PATH` | Additional reports written in the same run (repeatable) |
| `--fail-on SEV` | `info`/`low`/`medium`/`high` (default)/`critical`/`none` (compared with the effective severity) |
| `--config FILE` | Settings YAML (OIDC subject allow-list and org-wide policy, context layer); see below |
| `--no-context` | Report base severities only (no exposure-context escalation) |
| `causes` | List cause slugs with aliases and broader categories (`--format json`) |

Settings file (all keys optional):

```yaml
oidc:
  allowed_subjects:            # globs; a subject outside the list is reported (medium)
    - "repo:acme/*:environment:production"
    - "project_path:acme-platform/*:ref_type:branch:ref:main"
  org_wide_subjects: report-if-privileged   # report | report-if-privileged (default) | allow
  report_repo_wide: false      # also report repo:acme/app:* (low)
trust:
  trusted_accounts: ["111122223333"]   # your own accounts: no external ID needed
context:
  escalate: true
```

**Exit codes:** `0` no unwaived finding at/above `--fail-on`; `1` such findings exist (an expired waiver counts as a high finding); `2` usage or input error.

## Rules

| Rule | Sev. | Checks | Inputs |
|---|---|---|---|
| `aws-s3-public-bucket` | high/critical | public via policy, ACL or object ACL that Block Public Access does not stop; critical when write is public | TF, AWS |
| `aws-s3-public-access-block` | medium | account- and bucket-level Block Public Access fully on | TF, AWS |
| `aws-s3-encryption` | low | explicit default encryption (SSE-KMS recommended) | TF, AWS |
| `aws-ec2-admin-port-open` | high/critical | 22, 3389, WinRM, Telnet and DB ports (3306, 5432, 1433, 1521, 27017, 6379, 9200, ...) open via world CIDR, broad CIDR(s) or prefix list; critical for "all traffic" | TF, AWS |
| `aws-ec2-app-port-open` | medium | any other TCP port open to the world except 80 and 443; waive it for deliberate public entry points | TF, AWS |
| `aws-rds-public` | high/critical | `publicly_accessible`, critical when an SG admits the internet | TF, AWS |
| `aws-rds-encryption` | medium | `storage_encrypted` | TF, AWS |
| `aws-ebs-encryption` | medium | volumes, root devices, regional default encryption (account default counts) | TF, AWS |
| `aws-ec2-imdsv1` | medium (context: up to critical) | instances and launch templates must require IMDSv2 | TF, AWS |
| `aws-ec2-user-data-secrets` | high/critical | private keys, AWS key ids (critical) and secret-named literals in instance/launch-template user data (base64 decoded); redacted | TF |
| `aws-iam-oidc-trust` | high/critical | `sts:AssumeRoleWithWebIdentity` trust for GitHub Actions, GitLab, Terraform Cloud, EKS IRSA, Bitbucket, CircleCI, Google, Cognito, ...: missing/negated `sub`, wildcard or org-wide subject, no conditions (critical for multi-tenant issuers), missing `aud` where required; shows the previous subject when a plan widens it | TF, AWS |
| `aws-iam-role-trust-public` | critical | trust policy `Principal: "*"`/`{"AWS":"*"}` with no principal-restricting condition (`sts:ExternalId` alone is not one) | TF, AWS |
| `aws-iam-cross-account-trust` | medium (low if the role's own account is unknown; context: up to high) | `sts:AssumeRole` trust for another account with neither an external ID nor an organization condition; accounts in `trust.trusted_accounts` are skipped | TF, AWS |
| `aws-iam-wildcard-admin` | high | `*` on `*`, AdministratorAccess attachments, `Allow`+`NotAction`; downgraded if unattached | TF, AWS |
| `aws-iam-passrole-wildcard` | low/medium/high | `iam:PassRole` (incl. `iam:*`, `iam:Pass*`) on any role; severity depends on `iam:PassedToService` | TF, AWS |
| `aws-iam-user-keys-no-mfa` | medium | active access keys and no MFA device | AWS |
| `aws-cloudtrail-multi-region` | high | trail exists, logging, multi-region, log validation | TF, AWS |
| `aws-eks-public-endpoint` | high | public API endpoint without CIDR restriction (unset = `0.0.0.0/0`) | TF, AWS |
| `k8s-privileged-container` | high | `privileged: true` | K8s |
| `k8s-host-access` | high/critical | hostNetwork/hostPID/hostIPC, hostPath (critical for runtime sockets, `/`, `/etc`, kubelet) | K8s |
| `k8s-run-as-root` | medium | UID 0, or neither `runAsNonRoot` nor non-zero `runAsUser` (container overrides pod) | K8s |
| `k8s-resource-limits` | low/info | memory limit (low); CPU limit (info, since CPU limits are debated) | K8s |
| `k8s-image-latest` | medium | `:latest` or untagged (digest-pinned images pass) | K8s |
| `k8s-env-secret-literal` | high/critical | secret-looking env literals, AWS access key ids (critical); values are redacted in output | K8s |
| `k8s-network-policy-missing` | medium | namespaces with workloads and no NetworkPolicy | K8s |
| `waiver-expired` | high | an exception lapsed | waivers |

Every rule has a rationale, a remediation with a Terraform or YAML fix snippet (`guardrail explain <id>`)
and control mappings.

## Writing your own policies (Rego)

User policies are plain [Rego](https://www.openpolicyagent.org/docs/latest/policy-language/) (v1 syntax),
evaluated in-process by [regorus](https://github.com/microsoft/regorus), Microsoft's Rust Rego interpreter.
No OPA binary is needed. See [`policies/`](policies/):

```rego
package guardrail.require_owner_tag
import rego.v1

metadata := {
    "id": "org-require-owner-tag",
    "severity": "low",
    "rationale": "Ownership tags route incidents and cost to the right team.",
    "remediation": "Add tags = { owner = \"<team>\" }",
    "resource_types": ["aws_s3_bucket", "aws_instance"],
    "controls": {"soc2": ["CC8.1"], "iso27001": ["A.8.9"]},
}

deny contains v if {
    some r in input.resources
    r.type in metadata.resource_types
    not r.raw.tags.owner
    v := {"resource": r.id, "msg": sprintf("%s has no owner tag", [r.id]), "cause": "missing-owner-tag"}
}
```

- `input.resources[_]` holds `id`, `type`, `name`, `origin` (`kind`: terraform/kubernetes/aws), `location`, the normalised `spec` (e.g. `spec.containers`, `spec.ingress`) and the original attributes in `raw`.
- `deny`/`violation` results use `metadata.severity`. `warn` results are `low`. A result is a string or an object `{msg, resource?, severity?, cause?, evidence?}`.
- Packages with a `metadata` rule, or any package under `guardrail.*`, become rules. Other packages are helper libraries. `*_test.rego` files are skipped.
- Rego rules join the same pipeline as built-in rules: waivers, control mappings, SARIF, JUnit and evidence.

## Waivers

```yaml
waivers:
  - id: RISK-142
    rule: aws-s3-public-bucket          # id or glob
    resource: aws_s3_bucket.public_site # id or glob, default "*"
    justification: Static marketing site; public by design. Moving to CloudFront + OAC in Q1.
    approved_by: security@example.com
    ticket: SEC-2291
    expires: 2027-03-31                 # valid through this day
```

An active waiver suppresses the finding. It shows up as a SARIF `suppression`, a JUnit `<skipped>`, and
as "PASS (with exceptions)" in the evidence report. An **expired** waiver stops suppressing *and* raises
a high `waiver-expired` finding, so exceptions cannot quietly become permanent. Unused waivers produce a
warning. A justification is required.

## Outputs

| Format | Use |
|---|---|
| terminal | humans; colours auto-disabled when piped or with `NO_COLOR` |
| `json` | machines; full report plus summary, inputs and their hashes |
| `sarif` | GitHub code scanning. Rules carry `security-severity`, results carry stable `partialFingerprints`, logical locations and line numbers in plan/manifest files |
| `junit` | CI test reporting: one suite per rule, one test case per evaluated resource |
| `evidence` | Markdown compliance evidence (below) |

**The evidence report** is grouped by framework and control. Each control is PASS, PASS (with
exceptions), FAIL, or **NOT TESTED** (no in-scope resources: auditors need to see this, not a silent
pass). The report lists every evaluated resource and result, the waivers in force with approver and
expiry, the UTC timestamp, the tool version, and SHA-256 digests of every input plus a combined input
hash, so the results are reproducible.

**Control mappings** (CIS AWS Foundations v3.0.0, CIS Kubernetes v1.9.0, SOC 2 TSC CC-series,
ISO/IEC 27001:2022 Annex A) live in [`data/controls.yaml`](data/controls.yaml). They are
**approximate** and labelled as such in every report. Overlay your own control matrix with
`--controls`.

## CI integration

- **GitHub Actions:** [`examples/ci/github-actions.yml`](examples/ci/github-actions.yml) creates the plan with OIDC (no static keys), renders the Helm charts, then runs guardrail. It uploads SARIF to code scanning, publishes JUnit results and archives the evidence report for the audit window.
- **pre-commit:** this repo publishes hooks in [`.pre-commit-hooks.yaml`](.pre-commit-hooks.yaml). For consumer config, see [`examples/ci/pre-commit-config.yaml`](examples/ci/pre-commit-config.yaml).

```yaml
- name: guardrail
  run: guardrail scan build/ --policy policies/ --waivers guardrail-waivers.yaml --fail-on high
         --report sarif=build/guardrail.sarif --report evidence=build/compliance-evidence.md
- uses: github/codeql-action/upload-sarif@v3
  with: { sarif_file: build/guardrail.sarif, category: guardrail }
```

## Live AWS posture

`AwsPosture` ([`src/input/aws/mod.rs`](src/input/aws/mod.rs)) defines one method per read-only call:
`s3control:GetPublicAccessBlock`, `s3:ListBuckets`/`GetBucketPolicy`/`GetPublicAccessBlock`/`GetBucketAcl`/
`GetBucketOwnershipControls`/`GetBucketEncryption`, `ec2:DescribeSecurityGroups`/`GetManagedPrefixListEntries`/
`DescribeInstances`/`GetEbsEncryptionByDefault`/`DescribeVolumes`, `rds:DescribeDBInstances`,
`iam:GetAccountAuthorizationDetails`/`ListAccessKeys`/`ListMFADevices`, `cloudtrail:DescribeTrails`/
`GetTrailStatus`, `eks:DescribeCluster`, and for the exposure context `ec2:DescribeSubnets`/`DescribeRouteTables`,
`elbv2:DescribeLoadBalancers`/`DescribeTargetGroups`/`DescribeTargetHealth`. All of them are covered by the AWS-managed `SecurityAudit` policy.
Each method returns the real response shape.

`FixturePosture` reads an `aws.json` snapshot keyed by `"service:Operation"` (the scenario catalog
format). Per-resource calls are keyed by resource name, and API errors are recorded in their real
`{"Error": {"Code", "Message"}}` shape. The collector distinguishes three cases: **not configured**
(`NoSuchPublicAccessBlockConfiguration`, which is evidence), **not captured** (the rule stays silent),
and **failed** (`AccessDenied` on one bucket becomes a warning and the scan continues). IAM documents
are accepted URL-encoded (API/SDK) or decoded (CLI).

## Scenarios covered

The [`scenarios/`](scenarios/) directory holds the `security` category of the shared scenario catalog
(format: [`scenarios/SCHEMA.md`](scenarios/SCHEMA.md)), vendored so the tests run offline from this repo alone.

guardrail is a consumer of [`scenarios/security/public-exposure`](scenarios/security/public-exposure/scenario.yaml).
`tests/scenarios.rs` runs every variant and asserts that the expected rule fires on the expected
resource, with the expected `root_cause_category` as its `cause`. It also checks that the finding
cites the ground-truth evidence and that the rule does **not** fire on the planted red herrings.

| Variant | Input | Expected cause | Red herrings guardrail must ignore |
|---|---|---|---|
| `s3-public-via-policy` | terraform-plan.json | `s3-public-bucket-policy` | VPCE-scoped `Principal: {"AWS":"*"}`; `Deny` + `Principal "*"` |
| `s3-public-via-disabled-pab` | aws.json | `s3-public-acl` (account block disabled, no bucket block) | AllUsers grant neutralised by bucket-level `IgnorePublicAcls`; Deny-only bucket policy |
| `ssh-open-to-world` | terraform-plan.json | `sg-world-cidr` | 443 from the world; 22 from `10.0.0.0/8` |
| `ssh-open-via-broad-cidr` | aws.json | `sg-broad-cidr` (`0.0.0.0/1` + `128.0.0.0/1`) | 443 from the world; SSH from an SG |
| `ssh-open-via-prefix-list` | terraform-plan.json | `sg-world-prefix-list` (joined via config references) | ALB 443 from the world |
| `rds-publicly-accessible` | terraform-plan.json | `rds-publicly-accessible` (critical: SG open on 5432) | private replica on the same engine |
| `iam-wildcard-admin` | aws.json | `iam-wildcard-admin-policy` (default version v3) | `s3:*` on one bucket; `SecurityAudit` |

It is also a consumer of [`scenarios/security/federated-trust-and-context`](scenarios/security/federated-trust-and-context/scenario.yaml),
whose `expected.json` adds `expected_severity` (the **effective** severity after the context layer):

| Variant | Input | Expected cause / severity | Red herrings guardrail must ignore |
|---|---|---|---|
| `github-oidc-no-sub` | terraform-plan.json (trust from a deferred `aws_iam_policy_document`) | `iam-oidc-trust-missing-subject-condition`, critical (role writes state + Lambda) | release role pinned to an environment; Lambda service role |
| `irsa-wildcard-sub` | aws.json (URL-encoded) | `iam-oidc-trust-wildcard-subject` (`system:serviceaccount:*:payments-api`), high | exact IRSA subjects; EC2 node role |
| `gitlab-broad-project` | terraform-plan.json (module, update) | `iam-oidc-trust-wildcard-subject` (`project_path:*/infrastructure`), critical (AdministratorAccess), previous subject cited | group-wide plan role with ReadOnlyAccess |
| `tfc-no-conditions` | terraform-plan.json (data source in `prior_state`) | `iam-oidc-trust-no-conditions`, critical | scoped read-only plan role |
| `imdsv1-internet-facing` | terraform-plan.json | `ec2-imdsv1-enabled`, medium -> **critical** (ASG behind internet-facing ALB, role reads `arn:aws:s3:::*`) | bastion with public IP but IMDSv2 |
| `imdsv1-private` | terraform-plan.json | `ec2-imdsv1-enabled`, stays **medium** ("not escalated: private subnets via NAT, internal ALB") | world-open SG on an internal ALB |

`examples/baseline` (plan + manifests + aws.json) is the clean reference. A test asserts it has
**zero** high findings, and the CLI test runs it with `--fail-on low`. `examples/insecure` must trip
every rule that its input types can express.

**How much this proves.** The scenarios were written by the same author as the rules, so passing them
is a regression test, not a measure of accuracy. On the two IaC-review cases of a separate blind
held-out set (not included in this repo), v1.0.0 found 0 of 2. v1.1.0 adds rules for those classes of
mistake (cross-account trust, `ForAllValues` conditions); it has not been measured on new blind cases.

## Project layout

```
src/
  model.rs           common resource model (Inventory, Resource, typed Spec)
  policy_doc.rs      IAM/resource policy parsing (one-or-many, URL-encoded, conditions)
  input/             terraform.rs · kubernetes.rs · aws/{mod.rs (AwsPosture + collect), fixture.rs, types.rs}
  engine/            Rule trait, RuleMeta, Severity, Engine (waivers, results, fingerprints)
  rules/             aws/{s3,network,compute,iam,trust}.rs · k8s/mod.rs · net.rs (CIDR/prefix-list analysis)
  context.rs         exposure context: internet exposure + role privilege -> effective severity
  causes.rs          cause slug registry (aliases, broader categories)
  settings.rs        --config settings (OIDC allow-list, context layer)
  rego.rs            Rego policies via regorus
  controls.rs        control catalog (data/controls.yaml)
  waiver.rs          waivers
  report/            terminal · sarif · junit · evidence (+ JSON)
policies/            example org policies in Rego
examples/            insecure/, baseline/, waivers.yaml, ci/
tests/               scenarios.rs (scenario catalog) · cli.rs (end-to-end binary)
```

## Development

```bash
cargo fmt && cargo clippy --all-targets -- -D warnings && cargo test
```

The tests are all offline. There are unit tests per rule, loader and output, scenario-catalog tests,
and end-to-end CLI tests covering exit codes, SARIF/JUnit/evidence structure, waiver expiry and Rego.
Nothing calls AWS.

## Roadmap

Stubbed or not yet built:

- [ ] **Live `AwsPosture` implementation** on the AWS SDK for Rust (`aws-sdk-s3`, `-ec2`, `-iam`, ...), with pagination, multi-region fan-out and assume-role per account (AWS Organizations). The trait and response types are in place; only the fixture implementation ships today.
- [ ] A capture command (`guardrail capture`) that writes an `aws.json` snapshot, so evidence can be re-evaluated offline later.
- [ ] Mapping findings to `.tf` source lines (plan JSON has no source positions; today SARIF points at the plan file line).
- [ ] More rules: S3 TLS-only policy, versioning/MFA delete, KMS rotation, root access keys and the IAM credential report, unused credentials, VPC flow logs, GuardDuty/Config enablement, ALB TLS policies, Pod Security Admission labels, ServiceAccount token automount, capabilities.
- [x] Data-source resolution in plans (`prior_state` values of `aws_iam_policy_document`, deferred reads reconstructed from statement blocks).
- [ ] Nested-module reference edge cases; `jsonencode()` trust policies whose provider ARN *and* conditions are unknown cannot be reconstructed.
- [ ] Exposure context: ASGs, target health and CloudFront/API Gateway origins in live posture; ECS/Lambda workloads; NACLs; SSRF-prone app settings beyond IMDS.
- [ ] Rego: per-policy unit tests (`opa test` style), bundle loading, and `data.guardrail.config` for policy parameters.
- [ ] Evidence: signed reports (Sigstore/cosign attestation), HTML/PDF rendering, trend over time.
- [ ] Drift view: diff plan-time findings against live posture for the same resources.

Note: the Terraform plan fixtures are written by hand in the exact `terraform show -json` shape
(including `after_unknown` and `configuration` references), so the project never needs AWS
credentials to run.

## License

[MIT](LICENSE)

//! The common resource model.
//!
//! Every input (Terraform plan, Kubernetes manifests, live AWS posture) is normalised into a flat
//! [`Inventory`] of [`Resource`]s. Each resource carries a typed [`Spec`] that built-in rules match
//! on, plus the original `raw` attributes so Rego policies can reach anything the typed model does
//! not cover.
//!
//! Loaders resolve cross-resource joins up front (for example, a Terraform `aws_s3_bucket` is
//! merged with its `aws_s3_bucket_policy`, `aws_s3_bucket_acl` and public access block resources),
//! so rules evaluate self-contained facts and stay simple.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde::Serialize;

use crate::policy_doc::PolicyDocument;

/// Where a resource came from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Origin {
    /// A `resource_changes` entry of a `terraform show -json` plan.
    Terraform {
        address: String,
        actions: Vec<String>,
    },
    /// A document in a (possibly multi-document, Helm- or Kustomize-rendered) manifest stream.
    Kubernetes {
        api_version: String,
        /// Helm's `# Source: chart/templates/x.yaml` comment, when present.
        helm_source: Option<String>,
    },
    /// Live AWS posture collected through an [`crate::input::aws::AwsPosture`] implementation.
    AwsLive { account_id: String, region: String },
}

impl Origin {
    pub fn label(&self) -> &'static str {
        match self {
            Origin::Terraform { .. } => "terraform",
            Origin::Kubernetes { .. } => "kubernetes",
            Origin::AwsLive { .. } => "aws",
        }
    }
}

/// A position in an input file, used for SARIF regions and terminal output.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Location {
    pub file: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub line: Option<usize>,
}

/// One normalised resource.
#[derive(Debug, Clone, Serialize)]
pub struct Resource {
    /// Stable identifier: Terraform address, `Kind/namespace/name`, or ARN.
    pub id: String,
    /// Resource type, e.g. `aws_s3_bucket`, `k8s:Deployment`, `aws:ec2:security-group`.
    #[serde(rename = "type")]
    pub type_name: String,
    /// Human-friendly name (bucket name, workload name...).
    pub name: String,
    pub origin: Origin,
    pub location: Location,
    pub spec: Spec,
    /// Attribute paths whose value is only known after apply (`after_unknown`).
    #[serde(skip_serializing_if = "BTreeSet::is_empty")]
    pub unknown: BTreeSet<String>,
    /// Original attributes, exposed to Rego policies as `input.resources[_].raw`.
    pub raw: serde_json::Value,
}

impl Resource {
    pub fn is_unknown(&self, attr: &str) -> bool {
        self.unknown.contains(attr)
    }
}

/// Typed, normalised view of a resource. Built-in rules match on these variants.
#[derive(Debug, Clone, Serialize)]
#[serde(tag = "model", rename_all = "snake_case")]
// Resources are built once and stored in a Vec; boxing variants would only add indirection.
#[allow(clippy::large_enum_variant)]
pub enum Spec {
    AwsAccount(AwsAccount),
    S3Bucket(S3Bucket),
    SecurityGroup(SecurityGroup),
    Ec2Instance(Ec2Instance),
    EbsVolume(EbsVolume),
    RdsInstance(RdsInstance),
    IamPolicy(IamPolicy),
    IamRole(IamRole),
    IamUser(IamUser),
    Subnet(Subnet),
    LoadBalancer(LoadBalancer),
    TargetGroup(TargetGroup),
    AutoScalingGroup(AutoScalingGroup),
    CloudTrail(CloudTrail),
    EksCluster(EksCluster),
    K8sWorkload(Workload),
    K8sNamespace(Namespace),
    K8sNetworkPolicy(NetworkPolicy),
    /// Anything the typed model does not cover; still visible to Rego.
    Unmodelled,
}

// ---------------------------------------------------------------------------------------------
// AWS
// ---------------------------------------------------------------------------------------------

/// Account-wide settings. Only live posture can prove the *absence* of something (e.g. no trail),
/// so rules that depend on absence check [`Origin::AwsLive`].
#[derive(Debug, Clone, Default, Serialize)]
pub struct AwsAccount {
    pub account_id: Option<String>,
    pub s3_public_access_block: Option<Sourced<PublicAccessBlock>>,
    pub ebs_encryption_by_default: Option<bool>,
    /// Number of trails observed (live only).
    pub trail_count: Option<usize>,
}

/// A value plus the input element that set it, so findings can say *which* resource is at fault.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Sourced<T> {
    pub value: T,
    pub source: String,
}

impl<T> Sourced<T> {
    pub fn new(value: T, source: impl Into<String>) -> Self {
        Self {
            value,
            source: source.into(),
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct PublicAccessBlock {
    pub block_public_acls: bool,
    pub ignore_public_acls: bool,
    pub block_public_policy: bool,
    pub restrict_public_buckets: bool,
}

impl PublicAccessBlock {
    pub const ALL_ON: Self = Self {
        block_public_acls: true,
        ignore_public_acls: true,
        block_public_policy: true,
        restrict_public_buckets: true,
    };

    /// S3 applies the most restrictive combination of bucket and account settings.
    pub fn merge(a: Option<&Self>, b: Option<&Self>) -> Self {
        let a = a.copied().unwrap_or_default();
        let b = b.copied().unwrap_or_default();
        Self {
            block_public_acls: a.block_public_acls || b.block_public_acls,
            ignore_public_acls: a.ignore_public_acls || b.ignore_public_acls,
            block_public_policy: a.block_public_policy || b.block_public_policy,
            restrict_public_buckets: a.restrict_public_buckets || b.restrict_public_buckets,
        }
    }

    pub fn is_fully_enabled(&self) -> bool {
        *self == Self::ALL_ON
    }
}

impl fmt::Display for PublicAccessBlock {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "BlockPublicAcls={} IgnorePublicAcls={} BlockPublicPolicy={} RestrictPublicBuckets={}",
            self.block_public_acls,
            self.ignore_public_acls,
            self.block_public_policy,
            self.restrict_public_buckets
        )
    }
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct S3Bucket {
    pub name: String,
    pub policy: Option<Sourced<PolicyDocument>>,
    pub acl: Option<Sourced<BucketAcl>>,
    pub public_access_block: Option<Sourced<PublicAccessBlock>>,
    /// Account-level block from the *same* input, resolved by the loader.
    pub account_public_access_block: Option<Sourced<PublicAccessBlock>>,
    /// `BucketOwnerEnforced` disables ACLs entirely.
    pub object_ownership: Option<String>,
    pub encryption: Option<Sourced<BucketEncryption>>,
    /// Objects managed alongside the bucket whose ACL makes them public.
    pub public_objects: Vec<Sourced<String>>,
}

impl S3Bucket {
    pub fn effective_public_access_block(&self) -> PublicAccessBlock {
        PublicAccessBlock::merge(
            self.public_access_block.as_ref().map(|s| &s.value),
            self.account_public_access_block.as_ref().map(|s| &s.value),
        )
    }

    pub fn acls_disabled(&self) -> bool {
        self.object_ownership.as_deref() == Some("BucketOwnerEnforced")
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct BucketAcl {
    /// Canned ACL (`private`, `public-read`, ...) when one was used.
    pub canned: Option<String>,
    pub grants: Vec<AclGrant>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AclGrant {
    /// `Group`, `CanonicalUser`, `AmazonCustomerByEmail`.
    pub grantee_type: String,
    pub uri: Option<String>,
    pub permission: String,
}

pub const ALL_USERS_URI: &str = "http://acs.amazonaws.com/groups/global/AllUsers";
pub const AUTHENTICATED_USERS_URI: &str =
    "http://acs.amazonaws.com/groups/global/AuthenticatedUsers";

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BucketEncryption {
    /// `AES256`, `aws:kms`, `aws:kms:dsse`.
    pub algorithm: String,
    pub kms_key_id: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct SecurityGroup {
    pub group_id: Option<String>,
    pub name: String,
    pub vpc_id: Option<String>,
    pub ingress: Vec<IngressRule>,
}

/// One ingress permission, normalised across inline blocks, `aws_security_group_rule`,
/// `aws_vpc_security_group_ingress_rule` and EC2 `IpPermissions`.
#[derive(Debug, Clone, Default, Serialize)]
pub struct IngressRule {
    /// `tcp`, `udp`, `icmp` or `-1` (all).
    pub protocol: String,
    pub from_port: Option<u16>,
    pub to_port: Option<u16>,
    pub cidrs: Vec<String>,
    /// Referenced managed prefix lists, with their entries when the loader could resolve them.
    pub prefix_lists: Vec<PrefixListRef>,
    pub source_security_groups: Vec<String>,
    pub description: Option<String>,
    /// Input element that defined this rule.
    pub source: String,
}

impl IngressRule {
    /// True when the rule admits traffic to `port`.
    pub fn covers_port(&self, port: u16) -> bool {
        let proto = self.protocol.to_ascii_lowercase();
        if proto == "-1" || proto == "all" {
            return true;
        }
        if proto != "tcp" && proto != "6" && proto != "udp" && proto != "17" {
            return false;
        }
        match (self.from_port, self.to_port) {
            (Some(from), Some(to)) => from <= port && port <= to,
            // Terraform encodes "all ports" for tcp as 0-0 in some providers; treat missing as all.
            _ => true,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct PrefixListRef {
    pub id: String,
    /// `None` when the entries could not be resolved from the input.
    pub entries: Option<Vec<String>>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct Ec2Instance {
    pub instance_id: Option<String>,
    /// `required` (IMDSv2 only) or `optional` (IMDSv1 allowed). `None` = provider/AMI default.
    pub http_tokens: Option<String>,
    /// `enabled` / `disabled`.
    pub http_endpoint: Option<String>,
    /// `true` for `aws_launch_template` (same IMDS semantics).
    pub is_launch_template: bool,
    pub root_volume_encrypted: Option<bool>,
    /// Attached security groups: resource ids in the same input when resolvable, else AWS ids.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub security_groups: Vec<String>,
    /// Subnets (resource ids or AWS subnet ids). Launch templates usually leave this to the ASG.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub subnets: Vec<String>,
    /// `associate_public_ip_address`; `None` = subnet default.
    pub associate_public_ip: Option<bool>,
    /// A public address that is known to be attached (live `PublicIpAddress`, an EIP association).
    pub public_ip: Option<Sourced<String>>,
    /// Instance profile name/ARN/resource id, as written.
    pub instance_profile: Option<String>,
    /// Role behind the instance profile (resource id, ARN or role name), resolved by the loader.
    pub role: Option<String>,
    /// For instances launched from a launch template.
    pub launch_template: Option<String>,
    /// Decoded user data (only when the input carries it in clear or base64).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user_data: Option<Sourced<String>>,
    /// Instance tags (launch templates: tags propagated to instances, then the template's own).
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub tags: BTreeMap<String, String>,
}

/// How a subnet reaches the internet, resolved from route tables.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", content = "via", rename_all = "snake_case")]
pub enum SubnetRouting {
    /// Default route to an internet gateway, e.g. `aws_route_table.public: 0.0.0.0/0 -> igw-...`.
    Public(String),
    /// No default route to an internet gateway (NAT, transit gateway or no default route).
    Private(String),
    /// The route table association is not part of the input.
    #[default]
    Unknown,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct Subnet {
    pub subnet_id: Option<String>,
    pub vpc_id: Option<String>,
    pub cidr: Option<String>,
    pub map_public_ip_on_launch: Option<bool>,
    pub routing: SubnetRouting,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub tags: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct LoadBalancer {
    pub name: String,
    pub arn: Option<String>,
    /// `application`, `network`, `gateway` or `classic`.
    pub kind: String,
    /// `Some(true)` for `internet-facing`, `Some(false)` for `internal`.
    pub internet_facing: Option<bool>,
    pub security_groups: Vec<String>,
    pub subnets: Vec<String>,
    /// Target groups the load balancer forwards to (via listeners and rules).
    pub target_groups: Vec<String>,
    /// Instances registered directly (classic ELB).
    pub instances: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct TargetGroup {
    pub name: String,
    pub arn: Option<String>,
    /// Registered targets (instance resource ids or instance ids).
    pub targets: Vec<String>,
    /// Load balancers forwarding here, when the input states it directly (live
    /// `DescribeTargetGroups.LoadBalancerArns`).
    pub load_balancers: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct AutoScalingGroup {
    pub name: String,
    /// Launch template (resource id, id or name).
    pub launch_template: Option<String>,
    pub subnets: Vec<String>,
    pub target_groups: Vec<String>,
    /// Classic load balancer names.
    pub load_balancers: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct EbsVolume {
    pub volume_id: Option<String>,
    pub encrypted: Option<bool>,
    /// Account default from the same input (`aws_ebs_encryption_by_default`/
    /// `GetEbsEncryptionByDefault`).
    pub account_default_encryption: Option<bool>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct RdsInstance {
    pub identifier: String,
    pub engine: Option<String>,
    pub port: Option<u16>,
    pub publicly_accessible: Option<bool>,
    pub storage_encrypted: Option<bool>,
    pub is_cluster: bool,
    /// Security groups attached to the instance, resolved where the input allows.
    pub security_groups: Vec<SecurityGroupRef>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SecurityGroupRef {
    pub id: String,
    /// Resolved ingress rules, when the SG is present in the same input.
    pub ingress: Option<Vec<IngressRule>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum IamPolicyKind {
    /// Customer-managed policy (`aws_iam_policy`, IAM `Policies[]`).
    CustomerManaged,
    /// Inline policy embedded in a role, user or group.
    Inline,
    /// AWS-managed policy attachment such as `AdministratorAccess`.
    AwsManagedAttachment,
}

#[derive(Debug, Clone, Serialize)]
pub struct IamPolicy {
    pub name: String,
    pub kind: IamPolicyKind,
    pub arn: Option<String>,
    pub document: Option<PolicyDocument>,
    /// Principals (role/user/group identifiers) this policy is attached to.
    pub attached_to: Vec<String>,
}

/// An IAM role and who may assume it.
#[derive(Debug, Clone, Default, Serialize)]
pub struct IamRole {
    pub name: String,
    pub arn: Option<String>,
    /// The trust (assume-role) policy.
    pub trust_policy: Option<Sourced<PolicyDocument>>,
    /// True when the trust policy is only known after apply and could not be reconstructed.
    pub trust_policy_unknown: bool,
    /// The trust policy before this change (Terraform `before`), to explain regressions.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub previous_trust_policy: Option<PolicyDocument>,
    /// Instance profiles that carry this role.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub instance_profiles: Vec<String>,
}

impl IamRole {
    /// Identifiers other resources may use to refer to this role.
    pub fn identifiers<'a>(&'a self, resource_id: &'a str) -> impl Iterator<Item = &'a str> {
        std::iter::once(resource_id)
            .chain(std::iter::once(self.name.as_str()))
            .chain(self.arn.as_deref())
            .filter(|s| !s.is_empty())
    }
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct IamUser {
    pub name: String,
    pub active_access_keys: Option<usize>,
    /// `None` when the input cannot tell (Terraform cannot manage MFA association).
    pub mfa_enabled: Option<bool>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct CloudTrail {
    pub name: String,
    pub multi_region: Option<bool>,
    pub logging: Option<bool>,
    pub log_file_validation: Option<bool>,
    pub kms_key_id: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct EksCluster {
    pub name: String,
    pub endpoint_public_access: Option<bool>,
    pub endpoint_private_access: Option<bool>,
    /// Empty means the default `0.0.0.0/0`.
    pub public_access_cidrs: Vec<String>,
}

// ---------------------------------------------------------------------------------------------
// Kubernetes
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Default, Serialize)]
pub struct Workload {
    /// `Deployment`, `Pod`, `CronJob`, ...
    pub kind: String,
    pub namespace: String,
    /// True when the manifest did not set `metadata.namespace` (common in Helm output).
    pub namespace_defaulted: bool,
    pub host_network: bool,
    pub host_pid: bool,
    pub host_ipc: bool,
    pub host_path_volumes: Vec<HostPathVolume>,
    pub pod_run_as_non_root: Option<bool>,
    pub pod_run_as_user: Option<i64>,
    pub containers: Vec<Container>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct HostPathVolume {
    pub name: String,
    pub path: String,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct Container {
    pub name: String,
    pub image: String,
    pub init: bool,
    pub privileged: Option<bool>,
    pub allow_privilege_escalation: Option<bool>,
    pub run_as_non_root: Option<bool>,
    pub run_as_user: Option<i64>,
    pub limits_cpu: Option<String>,
    pub limits_memory: Option<String>,
    pub env: Vec<EnvVar>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct EnvVar {
    pub name: String,
    /// Literal value; `None` when set via `valueFrom`.
    pub value: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct Namespace {
    pub name: String,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct NetworkPolicy {
    pub namespace: String,
    /// True when `podSelector: {}` (applies to every pod in the namespace).
    pub selects_all_pods: bool,
}

// ---------------------------------------------------------------------------------------------
// Inventory
// ---------------------------------------------------------------------------------------------

/// All resources loaded for one scan.
#[derive(Debug, Clone, Default, Serialize)]
pub struct Inventory {
    pub resources: Vec<Resource>,
}

macro_rules! spec_iter {
    ($fn_name:ident, $variant:ident, $ty:ty) => {
        pub fn $fn_name(&self) -> impl Iterator<Item = (&Resource, &$ty)> {
            self.resources.iter().filter_map(|r| match &r.spec {
                Spec::$variant(s) => Some((r, s)),
                _ => None,
            })
        }
    };
}

impl Inventory {
    pub fn extend(&mut self, resources: impl IntoIterator<Item = Resource>) {
        self.resources.extend(resources);
    }

    pub fn get(&self, id: &str) -> Option<&Resource> {
        self.resources.iter().find(|r| r.id == id)
    }

    pub fn len(&self) -> usize {
        self.resources.len()
    }

    pub fn is_empty(&self) -> bool {
        self.resources.is_empty()
    }

    spec_iter!(accounts, AwsAccount, AwsAccount);
    spec_iter!(s3_buckets, S3Bucket, S3Bucket);
    spec_iter!(security_groups, SecurityGroup, SecurityGroup);
    spec_iter!(ec2_instances, Ec2Instance, Ec2Instance);
    spec_iter!(ebs_volumes, EbsVolume, EbsVolume);
    spec_iter!(rds_instances, RdsInstance, RdsInstance);
    spec_iter!(iam_policies, IamPolicy, IamPolicy);
    spec_iter!(iam_roles, IamRole, IamRole);
    spec_iter!(iam_users, IamUser, IamUser);
    spec_iter!(subnets, Subnet, Subnet);
    spec_iter!(load_balancers, LoadBalancer, LoadBalancer);
    spec_iter!(target_groups, TargetGroup, TargetGroup);
    spec_iter!(autoscaling_groups, AutoScalingGroup, AutoScalingGroup);
    spec_iter!(cloudtrails, CloudTrail, CloudTrail);
    spec_iter!(eks_clusters, EksCluster, EksCluster);
    spec_iter!(workloads, K8sWorkload, Workload);
    spec_iter!(namespaces, K8sNamespace, Namespace);
    spec_iter!(network_policies, K8sNetworkPolicy, NetworkPolicy);
}

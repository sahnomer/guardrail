//! Exposure context: the facts around a resource that change how bad a finding is.
//!
//! A rule looks at one setting ("IMDSv1 is allowed"). Whether that is a medium hygiene issue or
//! the first step of a breach depends on the surroundings: the 2019 Capital One breach was IMDSv1
//! on an *internet-facing* reverse proxy whose role could *read every bucket*. This module derives
//! those surroundings from the same inventory the rules see, input-agnostically (Terraform plan or
//! live posture):
//!
//! - **Internet exposure** of compute ([`Context::exposure`]):
//!   - behind an internet-facing ALB/NLB/CLB (launch template -> ASG -> target group -> listener ->
//!     load balancer, or a direct target group attachment);
//!   - a public IP (live `PublicIpAddress`, `associate_public_ip_address`, an EIP, or a subnet that
//!     maps public IPs on launch) together with a security group open to the world on any port;
//!   - subnet routing (default route to an internet gateway vs NAT / none) to prove a host private;
//!   - a world-open security group alone, or an explicit tag such as `exposure = internet`, is
//!     "likely" exposure (the network path is not fully visible in the inputs).
//! - **Role privilege** ([`Context::role_privilege`]): what the role behind an instance profile or
//!   a trust policy can do, from every policy attached to it: admin, write, broad data read,
//!   read-only.
//!
//! [`Context::adjust`] applies the escalation policy ([`ESCALATIONS`]) to a finding and returns
//! the effective severity plus a human-readable reason. The base severity is always kept, so the
//! report shows `base -> effective` and *why*.

use std::collections::HashMap;

use serde::Serialize;

use crate::engine::Severity;
use crate::model::*;
use crate::policy_doc::Statement;
use crate::rules::net;

// ---------------------------------------------------------------------------------------------
// Escalation policy
// ---------------------------------------------------------------------------------------------

/// How a cause reacts to context.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Escalation {
    /// SSRF-to-credentials (IMDSv1): +1 when the host is internet-facing (proven or likely),
    /// +1 more when its role can write, is admin, or can read data broadly.
    CredentialTheft,
    /// A plaintext secret on a host: +1 when the host is internet-facing.
    ExposedSecret,
    /// Who-can-assume problems: +1 when the role can write or is admin.
    RoleBlastRadius,
}

/// Causes whose severity depends on context, and how.
pub const ESCALATIONS: &[(&str, Escalation)] = &[
    ("ec2-imdsv1-enabled", Escalation::CredentialTheft),
    ("ec2-imdsv1-not-enforced", Escalation::CredentialTheft),
    ("ec2-user-data-secret", Escalation::ExposedSecret),
    (
        "iam-oidc-trust-missing-subject-condition",
        Escalation::RoleBlastRadius,
    ),
    ("iam-oidc-trust-no-conditions", Escalation::RoleBlastRadius),
    (
        "iam-oidc-trust-wildcard-subject",
        Escalation::RoleBlastRadius,
    ),
    (
        "iam-oidc-trust-missing-audience-condition",
        Escalation::RoleBlastRadius,
    ),
    ("iam-role-trust-public", Escalation::RoleBlastRadius),
    (
        "iam-cross-account-trust-no-external-id",
        Escalation::RoleBlastRadius,
    ),
];

/// Result of applying context to a finding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Adjustment {
    pub severity: Severity,
    pub reason: String,
    pub evidence: Vec<(String, String)>,
}

impl Severity {
    /// Raise by `steps` levels, capped at critical.
    pub fn raised(self, steps: usize) -> Severity {
        let order = [
            Severity::Info,
            Severity::Low,
            Severity::Medium,
            Severity::High,
            Severity::Critical,
        ];
        let i = order.iter().position(|s| *s == self).unwrap_or(0);
        order[(i + steps).min(order.len() - 1)]
    }
}

// ---------------------------------------------------------------------------------------------
// Privilege
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum PrivilegeLevel {
    /// No policy found in the inputs.
    Unknown,
    ReadOnly,
    /// Reads data broadly (objects in any bucket, any secret/parameter, KMS decrypt on `*`).
    DataRead,
    /// Changes something (writes objects, pushes images, passes roles, assumes roles...).
    Write,
    Admin,
}

impl PrivilegeLevel {
    pub fn describe(self) -> &'static str {
        match self {
            PrivilegeLevel::Unknown => "unknown permissions",
            PrivilegeLevel::ReadOnly => "read-only",
            PrivilegeLevel::DataRead => "can read data broadly",
            PrivilegeLevel::Write => "can write",
            PrivilegeLevel::Admin => "is admin",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Grant {
    pub level: PrivilegeLevel,
    /// e.g. `s3:PutObject on arn:aws:s3:::tfstate/*` (from `policy-name`)
    pub text: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Privilege {
    pub level: PrivilegeLevel,
    /// Most significant grants first.
    pub grants: Vec<Grant>,
    /// Policies considered.
    pub policies: Vec<String>,
}

impl Privilege {
    /// Up to four grants at the highest levels, `; `-separated.
    pub fn summary(&self) -> String {
        let mut shown: Vec<&str> = self
            .grants
            .iter()
            .filter(|g| {
                g.level >= PrivilegeLevel::DataRead || self.level < PrivilegeLevel::DataRead
            })
            .take(4)
            .map(|g| g.text.as_str())
            .collect();
        if shown.is_empty() {
            shown = self
                .grants
                .iter()
                .take(2)
                .map(|g| g.text.as_str())
                .collect();
        }
        let more = self.grants.len().saturating_sub(shown.len());
        let mut s = format!("{} ({})", self.level.describe(), shown.join("; "));
        if more > 0 {
            s.push_str(&format!(" +{more} more"));
        }
        s
    }
}

const READ_VERBS: &[&str] = &[
    "get", "list", "describe", "head", "view", "lookup", "search", "query", "scan", "select",
    "batchget", "read", "download", "filter", "simulate", "estimate", "preview", "check",
    "validate",
];

/// Reads that return data (as opposed to metadata) when granted broadly.
const DATA_READ_ACTIONS: &[&str] = &[
    "s3:getobject",
    "s3:getobjectversion",
    "secretsmanager:getsecretvalue",
    "ssm:getparameter",
    "ssm:getparameters",
    "ssm:getparametersbypath",
    "kms:decrypt",
    "dynamodb:getitem",
    "dynamodb:batchgetitem",
    "dynamodb:query",
    "dynamodb:scan",
    "rds-db:connect",
    "codecommit:gitpull",
];

/// Actions with no data or control value (auth tokens, telemetry, agent channels) that are
/// routinely granted, often on `*`.
const BENIGN_ACTIONS: &[&str] = &[
    "ecr:getauthorizationtoken",
    "sts:getcalleridentity",
    "logs:createlogstream",
    "logs:createloggroup",
    "logs:putlogevents",
    "logs:describelogstreams",
    "cloudwatch:putmetricdata",
    "xray:puttracesegments",
    "xray:puttelemetryrecords",
    "ssm:updateinstanceinformation",
    "ssmmessages:*",
    "ec2messages:*",
];

fn broad_resource(resources: &[&str]) -> bool {
    resources.iter().any(|r| {
        *r == "*"
            || r.ends_with(":*")
            || r.ends_with(":::*")
            || r.ends_with(":::*/*")
            || r.contains("::*")
    })
}

/// Classify one IAM action pattern.
pub fn action_level(action: &str, resources: &[&str]) -> PrivilegeLevel {
    let a = action.to_ascii_lowercase();
    if a == "*" || a == "*:*" {
        return if resources.contains(&"*") {
            PrivilegeLevel::Admin
        } else {
            PrivilegeLevel::Write
        };
    }
    if BENIGN_ACTIONS
        .iter()
        .any(|p| crate::util::wildcard_match(p, &a) && !a.ends_with(":*") || *p == a)
    {
        return PrivilegeLevel::ReadOnly;
    }
    let Some((svc, verb)) = a.split_once(':') else {
        return PrivilegeLevel::Write;
    };
    if svc == "sts" && verb.starts_with("assumerole") {
        return PrivilegeLevel::Write;
    }
    let data_read = DATA_READ_ACTIONS
        .iter()
        .any(|d| crate::util::wildcard_match(&a, d));
    // A verb wildcard (`Get*`, `*`) covers whatever its literal prefix allows.
    let literal = verb.split(['*', '?']).next().unwrap_or("");
    let read = if verb.contains('*') || verb.contains('?') {
        !literal.is_empty()
            && READ_VERBS
                .iter()
                .any(|r| literal.starts_with(r) || r.starts_with(literal) && literal.len() >= 3)
    } else {
        READ_VERBS.iter().any(|r| verb.starts_with(r))
    };
    if !read && !(data_read && (verb == "decrypt" || verb == "connect" || verb == "gitpull")) {
        return PrivilegeLevel::Write;
    }
    if data_read && broad_resource(resources) {
        PrivilegeLevel::DataRead
    } else {
        PrivilegeLevel::ReadOnly
    }
}

fn statement_grants(st: &Statement, policy: &str) -> Vec<Grant> {
    if !st.is_allow() {
        return Vec::new();
    }
    let resources: Vec<&str> = st.resources().collect();
    let res_text = {
        let mut r: Vec<&str> = resources.iter().take(3).copied().collect();
        if resources.len() > 3 {
            r.push("...");
        }
        if r.is_empty() {
            "(NotResource)".to_string()
        } else {
            r.join(", ")
        }
    };
    if !st.not_action.is_empty() {
        let level = if resources.contains(&"*") {
            PrivilegeLevel::Admin
        } else {
            PrivilegeLevel::Write
        };
        return vec![Grant {
            level,
            text: format!(
                "every action except {} on {res_text} (from {policy})",
                st.not_action.iter().cloned().collect::<Vec<_>>().join(", ")
            ),
        }];
    }
    let mut by_level: Vec<(PrivilegeLevel, Vec<&str>)> = Vec::new();
    for a in st.actions() {
        let l = action_level(a, &resources);
        match by_level.iter_mut().find(|(lv, _)| *lv == l) {
            Some((_, v)) => v.push(a),
            None => by_level.push((l, vec![a])),
        }
    }
    by_level
        .into_iter()
        .map(|(level, acts)| {
            let mut shown: Vec<&str> = acts.iter().take(4).copied().collect();
            if acts.len() > 4 {
                shown.push("...");
            }
            Grant {
                level,
                text: format!("{} on {res_text} (from {policy})", shown.join(", ")),
            }
        })
        .collect()
}

/// Level of an AWS-managed policy known only by name.
fn managed_policy_level(name: &str) -> Option<PrivilegeLevel> {
    Some(match name {
        "AdministratorAccess" => PrivilegeLevel::Admin,
        "PowerUserAccess" | "IAMFullAccess" => PrivilegeLevel::Write,
        "ReadOnlyAccess" | "AmazonS3ReadOnlyAccess" => PrivilegeLevel::DataRead,
        "ViewOnlyAccess"
        | "SecurityAudit"
        | "AmazonSSMManagedInstanceCore"
        | "AmazonEC2ContainerRegistryReadOnly"
        | "CloudWatchAgentServerPolicy" => PrivilegeLevel::ReadOnly,
        n if n.contains("FullAccess") || n.contains("PowerUser") => PrivilegeLevel::Write,
        n if n.contains("ReadOnly") => PrivilegeLevel::ReadOnly,
        _ => return None,
    })
}

// ---------------------------------------------------------------------------------------------
// Exposure
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum ExposureLevel {
    /// Proven not reachable: private subnets, no public IP, no internet-facing load balancer, or
    /// no security group admits the internet.
    NotExposed,
    /// Not enough facts in the inputs.
    Unknown,
    /// A world-open security group (or an explicit exposure tag), network path not fully visible.
    Likely,
    /// A complete path: internet-facing load balancer, or public IP + world-open security group.
    InternetFacing,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Exposure {
    pub level: ExposureLevel,
    /// Facts that make the resource reachable.
    pub paths: Vec<String>,
    /// Facts that block reachability.
    pub blockers: Vec<String>,
    /// What could not be resolved.
    pub gaps: Vec<String>,
}

impl Exposure {
    pub fn is_exposed(&self) -> bool {
        self.level >= ExposureLevel::Likely
    }

    pub fn describe(&self) -> String {
        let word = match self.level {
            ExposureLevel::InternetFacing => "internet-facing",
            ExposureLevel::Likely => "likely internet-facing",
            ExposureLevel::NotExposed => "not internet-facing",
            ExposureLevel::Unknown => "exposure unknown",
        };
        let facts = if self.is_exposed() || self.blockers.is_empty() {
            &self.paths
        } else {
            &self.blockers
        };
        let mut s = word.to_string();
        if !facts.is_empty() {
            s.push_str(": ");
            s.push_str(&facts.join("; "));
        }
        if self.level == ExposureLevel::Likely && !self.gaps.is_empty() {
            s.push_str(&format!(" (not proven: {})", self.gaps.join("; ")));
        }
        s
    }
}

/// Tag keys/values that declare internet exposure.
fn declared_exposure(tags: &std::collections::BTreeMap<String, String>) -> Option<String> {
    tags.iter()
        .find(|(k, v)| {
            let k = k.to_ascii_lowercase();
            let v = v.to_ascii_lowercase();
            (k.contains("exposure") || k == "tier" || k.contains("visibility") || k == "zone")
                && matches!(
                    v.as_str(),
                    "internet" | "public" | "internet-facing" | "dmz" | "edge" | "external"
                )
        })
        .map(|(k, v)| format!("tag {k}={v}"))
}

fn ports(rule: &IngressRule) -> String {
    let proto = match rule.protocol.as_str() {
        "-1" | "all" => return "all traffic".into(),
        "6" => "tcp",
        "17" => "udp",
        p => p,
    };
    match (rule.from_port, rule.to_port) {
        (Some(f), Some(t)) if f == t => format!("{proto}/{f}"),
        (Some(f), Some(t)) => format!("{proto}/{f}-{t}"),
        _ => format!("{proto}/all"),
    }
}

// ---------------------------------------------------------------------------------------------
// Context
// ---------------------------------------------------------------------------------------------

pub struct Context<'a> {
    inv: &'a Inventory,
    /// identifier -> resource indices
    ids: HashMap<String, Vec<usize>>,
}

fn identifiers(r: &Resource) -> Vec<String> {
    let mut out = vec![r.id.clone()];
    if !r.name.is_empty() {
        out.push(r.name.clone());
    }
    for k in ["id", "arn", "name"] {
        if let Some(v) = r.raw.get(k).and_then(|v| v.as_str()) {
            out.push(v.to_string());
        }
    }
    match &r.spec {
        Spec::SecurityGroup(s) => out.extend(s.group_id.clone()),
        Spec::Subnet(s) => out.extend(s.subnet_id.clone()),
        Spec::Ec2Instance(e) => out.extend(e.instance_id.clone()),
        Spec::IamRole(role) => {
            out.push(role.name.clone());
            out.extend(role.arn.clone());
        }
        Spec::LoadBalancer(lb) => {
            out.push(lb.name.clone());
            out.extend(lb.arn.clone());
        }
        Spec::TargetGroup(tg) => {
            out.push(tg.name.clone());
            out.extend(tg.arn.clone());
        }
        Spec::AutoScalingGroup(a) => out.push(a.name.clone()),
        _ => {}
    }
    out.retain(|s| !s.is_empty());
    out
}

impl<'a> Context<'a> {
    pub fn build(inv: &'a Inventory) -> Self {
        let mut ids: HashMap<String, Vec<usize>> = HashMap::new();
        for (i, r) in inv.resources.iter().enumerate() {
            for id in identifiers(r) {
                let e = ids.entry(id).or_default();
                if !e.contains(&i) {
                    e.push(i);
                }
            }
        }
        Self { inv, ids }
    }

    /// Resources a reference string may point at.
    fn resolve(&self, reference: &str) -> impl Iterator<Item = &'a Resource> + '_ {
        self.ids
            .get(reference)
            .into_iter()
            .flatten()
            .map(|i| &self.inv.resources[*i])
    }

    fn refers_to(&self, reference: &str, target: &Resource) -> bool {
        reference == target.id || self.resolve(reference).any(|r| r.id == target.id)
    }

    fn security_group(&self, reference: &str) -> Option<(&'a Resource, &'a SecurityGroup)> {
        self.resolve(reference).find_map(|r| match &r.spec {
            Spec::SecurityGroup(s) => Some((r, s)),
            _ => None,
        })
    }

    fn subnet(&self, reference: &str) -> Option<(&'a Resource, &'a Subnet)> {
        self.resolve(reference).find_map(|r| match &r.spec {
            Spec::Subnet(s) => Some((r, s)),
            _ => None,
        })
    }

    pub fn role(&self, reference: &str) -> Option<(&'a Resource, &'a IamRole)> {
        self.resolve(reference).find_map(|r| match &r.spec {
            Spec::IamRole(s) => Some((r, s)),
            _ => None,
        })
    }

    /// What the role named by `reference` (resource id, ARN or name) can do.
    pub fn role_privilege(&self, reference: &str) -> Privilege {
        let mut names: Vec<String> = vec![reference.to_string()];
        if let Some((r, role)) = self.role(reference) {
            names.extend(role.identifiers(&r.id).map(str::to_string));
        }
        let mut grants: Vec<Grant> = Vec::new();
        let mut policies = Vec::new();
        for (r, p) in self.inv.iam_policies() {
            if !p.attached_to.iter().any(|a| names.contains(a)) {
                continue;
            }
            policies.push(r.id.clone());
            match &p.document {
                Some(doc) => {
                    for st in doc.statements() {
                        grants.extend(statement_grants(st, &p.name));
                    }
                }
                None => {
                    if let Some(level) = managed_policy_level(&p.name) {
                        grants.push(Grant {
                            level,
                            text: format!("AWS-managed {}", p.name),
                        });
                    }
                }
            }
        }
        grants.sort_by_key(|a| std::cmp::Reverse(a.level));
        let level = grants
            .iter()
            .map(|g| g.level)
            .max()
            .unwrap_or(PrivilegeLevel::Unknown);
        Privilege {
            level,
            grants,
            policies,
        }
    }

    /// Internet exposure of an EC2 instance or launch template.
    pub fn exposure(&self, r: &Resource) -> Option<Exposure> {
        let Spec::Ec2Instance(e) = &r.spec else {
            return None;
        };
        let mut paths = Vec::new();
        let mut blockers = Vec::new();
        let mut gaps = Vec::new();

        // Where the compute actually runs: the template's ASGs, instances launched from it.
        let asgs: Vec<(&Resource, &AutoScalingGroup)> = self
            .inv
            .autoscaling_groups()
            .filter(|(_, a)| {
                a.launch_template
                    .as_deref()
                    .is_some_and(|lt| self.refers_to(lt, r))
            })
            .collect();
        let mut subnet_refs: Vec<String> = e.subnets.clone();
        for (_, a) in &asgs {
            subnet_refs.extend(a.subnets.iter().cloned());
        }
        subnet_refs.dedup();

        // Load balancer path.
        let mut tg_refs: Vec<String> = asgs
            .iter()
            .flat_map(|(_, a)| a.target_groups.clone())
            .collect();
        for (tr, tg) in self.inv.target_groups() {
            if tg.targets.iter().any(|t| self.refers_to(t, r)) {
                tg_refs.push(tr.id.clone());
            }
        }
        let classic: Vec<&String> = asgs
            .iter()
            .flat_map(|(_, a)| a.load_balancers.iter())
            .collect();
        let mut lb_internal = Vec::new();
        for (lr, lb) in self.inv.load_balancers() {
            let via_tg = tg_refs.iter().find(|t| {
                lb.target_groups
                    .iter()
                    .any(|lt| lt == *t || self.resolve(lt).any(|x| self.refers_to(t, x)))
                    || self.resolve(t).any(|tgr| match &tgr.spec {
                        Spec::TargetGroup(tg) => {
                            tg.load_balancers.iter().any(|l| self.refers_to(l, lr))
                        }
                        _ => false,
                    })
            });
            let direct = lb.instances.iter().any(|i| self.refers_to(i, r))
                || classic.iter().any(|c| self.refers_to(c, lr));
            if via_tg.is_none() && !direct {
                continue;
            }
            let how = via_tg
                .map(|t| format!(" via target group {t}"))
                .unwrap_or_default();
            match lb.internet_facing {
                Some(true) => paths.push(format!(
                    "behind internet-facing {} load balancer {}{how}",
                    lb.kind, lr.id
                )),
                Some(false) => {
                    lb_internal.push(format!("only behind internal load balancer {}{how}", lr.id))
                }
                None => gaps.push(format!("scheme of load balancer {} unknown", lr.id)),
            }
        }
        let lb_internet = !paths.is_empty();
        blockers.extend(lb_internal);

        // Security groups open to the world.
        let mut world_sg = Vec::new();
        let mut sg_resolved = 0;
        for sg_ref in &e.security_groups {
            match self.security_group(sg_ref) {
                Some((sr, sg)) => {
                    sg_resolved += 1;
                    let open: Vec<String> = sg
                        .ingress
                        .iter()
                        .filter_map(|rule| {
                            let ex = net::exposures(rule);
                            ex.first().map(|x| {
                                format!(
                                    "{} from {}",
                                    ports(rule),
                                    x.path.trim_start_matches("direct CIDR ")
                                )
                            })
                        })
                        .collect();
                    if !open.is_empty() {
                        let id = sg.group_id.as_deref().filter(|g| *g != sr.id.as_str());
                        world_sg.push(format!(
                            "security group {}{} admits {}",
                            sr.id,
                            id.map(|g| format!(" ({g})")).unwrap_or_default(),
                            open.join(", ")
                        ));
                    }
                }
                None => gaps.push(format!("security group {sg_ref} not in inputs")),
            }
        }
        if e.security_groups.is_empty() {
            gaps.push("no security groups attached in the inputs".into());
        }

        // Subnets and routing.
        let mut public_subnets = Vec::new();
        let mut private_subnets = Vec::new();
        let mut maps_public_ip = Vec::new();
        for s in &subnet_refs {
            match self.subnet(s) {
                Some((sr, sn)) => {
                    let label = sn
                        .subnet_id
                        .clone()
                        .filter(|i| *i != sr.id)
                        .map(|i| format!("{} ({i})", sr.id))
                        .unwrap_or_else(|| sr.id.clone());
                    match &sn.routing {
                        SubnetRouting::Public(via) => {
                            public_subnets.push(format!("public subnet {label} ({via})"))
                        }
                        SubnetRouting::Private(via) => {
                            private_subnets.push(format!("private subnet {label} ({via})"))
                        }
                        SubnetRouting::Unknown => {
                            gaps.push(format!("routing of subnet {label} not in inputs"))
                        }
                    }
                    if sn.map_public_ip_on_launch == Some(true) {
                        maps_public_ip.push(label);
                    }
                }
                None => gaps.push(format!("subnet {s} not in inputs")),
            }
        }
        if subnet_refs.is_empty() {
            gaps.push("subnets not in inputs".into());
        }
        let all_private = !subnet_refs.is_empty() && private_subnets.len() == subnet_refs.len();

        // Public address.
        let mut public_ip = Vec::new();
        if let Some(ip) = &e.public_ip {
            public_ip.push(format!("public IP {} ({})", ip.value, ip.source));
        }
        match e.associate_public_ip {
            Some(true) => public_ip.push("associate_public_ip_address = true".into()),
            Some(false) if e.public_ip.is_none() => {
                blockers.push("no public IP (associate_public_ip_address = false)".into())
            }
            None if !maps_public_ip.is_empty() => public_ip.push(format!(
                "subnet {} assigns public IPs on launch",
                maps_public_ip.join(", ")
            )),
            _ => {}
        }
        let has_public_ip = !public_ip.is_empty();

        let declared = declared_exposure(&e.tags);

        let level = if lb_internet || (has_public_ip && !world_sg.is_empty() && !all_private) {
            if !lb_internet {
                paths.extend(public_ip.clone());
                paths.extend(public_subnets.clone());
            }
            paths.extend(world_sg.clone());
            ExposureLevel::InternetFacing
        } else if all_private && !has_public_ip {
            blockers.extend(private_subnets.clone());
            blockers.push("no internet-facing load balancer targets it".into());
            ExposureLevel::NotExposed
        } else if !world_sg.is_empty() || (has_public_ip && sg_resolved < e.security_groups.len()) {
            paths.extend(world_sg.clone());
            paths.extend(public_ip.clone());
            paths.extend(public_subnets.clone());
            if let Some(d) = &declared {
                paths.push(d.clone());
            }
            ExposureLevel::Likely
        } else if let Some(d) = declared {
            paths.push(d);
            ExposureLevel::Likely
        } else if sg_resolved > 0 && sg_resolved == e.security_groups.len() {
            blockers.push("no attached security group admits the internet".into());
            blockers.push("no internet-facing load balancer targets it".into());
            ExposureLevel::NotExposed
        } else {
            ExposureLevel::Unknown
        };
        if level == ExposureLevel::InternetFacing || level == ExposureLevel::Likely {
            gaps.retain(|g| !g.starts_with("no security groups"));
        }
        Some(Exposure {
            level,
            paths,
            blockers,
            gaps,
        })
    }

    /// Apply the escalation policy for `cause` to a finding on `resource_id` with severity
    /// `base`. `None` when the cause is not context-sensitive.
    pub fn adjust(&self, cause: &str, resource_id: &str, base: Severity) -> Option<Adjustment> {
        let canonical = crate::causes::canonical(cause);
        let (_, policy) = ESCALATIONS.iter().find(|(c, _)| *c == canonical)?;
        let resource = self.inv.get(resource_id)?;
        match policy {
            Escalation::CredentialTheft | Escalation::ExposedSecret => {
                let Spec::Ec2Instance(e) = &resource.spec else {
                    return None;
                };
                let exposure = self.exposure(resource)?;
                let mut evidence = vec![("internet_exposure".to_string(), exposure.describe())];
                let role_ref = e.role.clone();
                let privilege = role_ref.as_deref().map(|r| self.role_privilege(r));
                match (&role_ref, &privilege) {
                    (Some(r), Some(p)) => {
                        evidence.push(("instance_role".into(), r.clone()));
                        if !p.grants.is_empty() {
                            evidence.push(("role_permissions".into(), p.summary()));
                        }
                    }
                    _ => {
                        if let Some(profile) = &e.instance_profile {
                            evidence.push((
                                "instance_profile".into(),
                                format!("{profile} (role not in inputs)"),
                            ));
                        }
                    }
                }
                if !exposure.is_exposed() {
                    let why = if exposure.level == ExposureLevel::NotExposed {
                        exposure.describe()
                    } else {
                        format!(
                            "no evidence of internet exposure in the inputs ({})",
                            exposure.gaps.join("; ")
                        )
                    };
                    return Some(Adjustment {
                        severity: base,
                        reason: format!("not escalated: {why}"),
                        evidence,
                    });
                }
                let mut steps = 1;
                let mut why = vec![format!("{} is {}", resource.id, exposure.describe())];
                if *policy == Escalation::CredentialTheft {
                    if let Some(p) = privilege
                        .as_ref()
                        .filter(|p| p.level >= PrivilegeLevel::DataRead)
                    {
                        steps += 1;
                        why.push(format!(
                            "its instance role {} {}",
                            role_ref.as_deref().unwrap_or("?"),
                            p.summary()
                        ));
                    } else if role_ref.is_none() && e.instance_profile.is_none() {
                        why.push("no instance profile is attached, so IMDS holds no role credentials (user data is still readable)".into());
                    }
                }
                let severity = base.raised(steps);
                Some(Adjustment {
                    severity,
                    reason: escalation_reason(base, severity, &why.join("; ")),
                    evidence,
                })
            }
            Escalation::RoleBlastRadius => {
                let p = self.role_privilege(&resource.id);
                let mut evidence = Vec::new();
                if !p.grants.is_empty() {
                    evidence.push(("role_permissions".to_string(), p.summary()));
                }
                if p.level >= PrivilegeLevel::Write {
                    let severity = base.raised(1);
                    Some(Adjustment {
                        severity,
                        reason: escalation_reason(
                            base,
                            severity,
                            &format!("the role {}", p.summary()),
                        ),
                        evidence,
                    })
                } else {
                    Some(Adjustment {
                        severity: base,
                        reason: match p.level {
                            PrivilegeLevel::Unknown => "not escalated: no policy attached to the role was found in the inputs".to_string(),
                            level => format!("not escalated: the role is {}", level.describe()),
                        },
                        evidence,
                    })
                }
            }
        }
    }
}

fn escalation_reason(base: Severity, effective: Severity, why: &str) -> String {
    if base == effective {
        format!("kept at {base} (already the maximum): {why}")
    } else {
        format!("escalated {base} -> {effective}: {why}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy_doc::PolicyDocument;
    use crate::rules::testutil::*;

    #[test]
    fn action_levels() {
        let star = ["*"];
        assert_eq!(action_level("*", &star), PrivilegeLevel::Admin);
        assert_eq!(
            action_level("s3:GetObject", &star),
            PrivilegeLevel::DataRead
        );
        assert_eq!(action_level("s3:Get*", &star), PrivilegeLevel::DataRead);
        assert_eq!(
            action_level("s3:GetObject", &["arn:aws:s3:::app-data/*"]),
            PrivilegeLevel::ReadOnly
        );
        assert_eq!(
            action_level("s3:PutObject", &["arn:aws:s3:::tf/*"]),
            PrivilegeLevel::Write
        );
        assert_eq!(
            action_level("s3:*", &["arn:aws:s3:::tf"]),
            PrivilegeLevel::Write
        );
        assert_eq!(
            action_level("ecr:GetAuthorizationToken", &star),
            PrivilegeLevel::ReadOnly
        );
        assert_eq!(action_level("ecr:PutImage", &star), PrivilegeLevel::Write);
        assert_eq!(
            action_level("s3:ListAllMyBuckets", &star),
            PrivilegeLevel::ReadOnly
        );
        assert_eq!(action_level("kms:Decrypt", &star), PrivilegeLevel::DataRead);
        assert_eq!(action_level("sts:AssumeRole", &star), PrivilegeLevel::Write);
        assert_eq!(
            action_level("ec2:Describe*", &star),
            PrivilegeLevel::ReadOnly
        );
        assert_eq!(
            action_level("logs:PutLogEvents", &star),
            PrivilegeLevel::ReadOnly
        );
        assert_eq!(action_level("logs:*", &star), PrivilegeLevel::Write);
        assert_eq!(
            action_level("ssmmessages:OpenDataChannel", &star),
            PrivilegeLevel::ReadOnly
        );
    }

    #[test]
    fn severity_raise_caps() {
        assert_eq!(Severity::Medium.raised(1), Severity::High);
        assert_eq!(Severity::Medium.raised(2), Severity::Critical);
        assert_eq!(Severity::High.raised(5), Severity::Critical);
    }

    fn sg(id: &str, cidr: &str, port: u16) -> Resource {
        tf_resource(
            id,
            Spec::SecurityGroup(SecurityGroup {
                group_id: Some(format!("sg-{port}")),
                name: id.into(),
                ingress: vec![IngressRule {
                    protocol: "tcp".into(),
                    from_port: Some(port),
                    to_port: Some(port),
                    cidrs: vec![cidr.into()],
                    ..Default::default()
                }],
                ..Default::default()
            }),
        )
    }

    fn lt(sgs: &[&str], role: Option<&str>) -> Resource {
        tf_resource(
            "aws_launch_template.edge",
            Spec::Ec2Instance(Ec2Instance {
                http_tokens: Some("optional".into()),
                is_launch_template: true,
                security_groups: sgs.iter().map(|s| s.to_string()).collect(),
                role: role.map(str::to_string),
                ..Default::default()
            }),
        )
    }

    fn role_policy(role: &str, doc: &str) -> Resource {
        tf_resource(
            "aws_iam_role_policy.p",
            Spec::IamPolicy(IamPolicy {
                name: "p".into(),
                kind: IamPolicyKind::Inline,
                arn: None,
                document: Some(PolicyDocument::parse(doc).unwrap()),
                attached_to: vec![role.into()],
            }),
        )
    }

    #[test]
    fn world_sg_and_broad_read_role_escalate_imdsv1_to_critical() {
        let inv = Inventory {
            resources: vec![
                lt(&["sg-443"], Some("edge-role")),
                sg("aws_security_group.edge", "0.0.0.0/0", 443),
                role_policy(
                    "edge-role",
                    r#"{"Statement":[{"Effect":"Allow","Action":["s3:ListAllMyBuckets","s3:GetObject"],"Resource":"*"}]}"#,
                ),
            ],
        };
        let ctx = Context::build(&inv);
        let adj = ctx
            .adjust(
                "imdsv1-enabled",
                "aws_launch_template.edge",
                Severity::Medium,
            )
            .unwrap();
        assert_eq!(adj.severity, Severity::Critical);
        assert!(adj.reason.contains("0.0.0.0/0"), "{}", adj.reason);
        assert!(adj.reason.contains("s3:GetObject"), "{}", adj.reason);
    }

    #[test]
    fn private_subnet_blocks_escalation() {
        let mut inst = lt(&["aws_security_group.edge"], None);
        if let Spec::Ec2Instance(e) = &mut inst.spec {
            e.subnets = vec!["aws_subnet.private".into()];
        }
        let inv = Inventory {
            resources: vec![
                inst,
                sg("aws_security_group.edge", "10.0.0.0/8", 443),
                tf_resource(
                    "aws_subnet.private",
                    Spec::Subnet(Subnet {
                        routing: SubnetRouting::Private("0.0.0.0/0 -> nat".into()),
                        ..Default::default()
                    }),
                ),
            ],
        };
        let ctx = Context::build(&inv);
        let adj = ctx
            .adjust(
                "ec2-imdsv1-enabled",
                "aws_launch_template.edge",
                Severity::Medium,
            )
            .unwrap();
        assert_eq!(adj.severity, Severity::Medium);
        assert!(adj.reason.starts_with("not escalated"), "{}", adj.reason);
        assert!(adj.reason.contains("private subnet"), "{}", adj.reason);
    }

    #[test]
    fn internet_facing_lb_via_asg_is_proven() {
        let inv = Inventory {
            resources: vec![
                lt(&[], None),
                tf_resource(
                    "aws_autoscaling_group.edge",
                    Spec::AutoScalingGroup(AutoScalingGroup {
                        name: "edge".into(),
                        launch_template: Some("aws_launch_template.edge".into()),
                        target_groups: vec!["aws_lb_target_group.edge".into()],
                        ..Default::default()
                    }),
                ),
                tf_resource(
                    "aws_lb_target_group.edge",
                    Spec::TargetGroup(TargetGroup {
                        name: "edge".into(),
                        ..Default::default()
                    }),
                ),
                tf_resource(
                    "aws_lb.public",
                    Spec::LoadBalancer(LoadBalancer {
                        name: "public".into(),
                        kind: "application".into(),
                        internet_facing: Some(true),
                        target_groups: vec!["aws_lb_target_group.edge".into()],
                        ..Default::default()
                    }),
                ),
            ],
        };
        let ctx = Context::build(&inv);
        let e = ctx
            .exposure(inv.get("aws_launch_template.edge").unwrap())
            .unwrap();
        assert_eq!(e.level, ExposureLevel::InternetFacing);
        assert!(e.paths[0].contains("aws_lb.public"));
    }
}

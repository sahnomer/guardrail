//! Terraform plan loader (`terraform show -json plan.out`).
//!
//! Works on `resource_changes[*].change.after` (the planned state) and `after_unknown` (values
//! known only after apply). AWS provider v4+ splits one logical resource across many Terraform
//! resources (an S3 bucket's policy, ACL, public access block and encryption are each their own
//! resource), and at plan time the companion's `bucket` argument is usually *unknown* because it
//! references a not-yet-created bucket. Joins therefore use the plan's `configuration` section
//! (expression `references`) when literal values are not available, the same way Terraform
//! itself wires the dependency graph.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use serde::Deserialize;
use serde_json::{Value, json};

use crate::model::*;
use crate::policy_doc::PolicyDocument;
use crate::util::line_of;

#[derive(Deserialize)]
struct Plan {
    #[serde(default)]
    resource_changes: Vec<ResourceChange>,
    #[serde(default)]
    configuration: Value,
    /// State read during planning; holds the values of data sources that were already read.
    #[serde(default)]
    prior_state: Value,
}

#[derive(Deserialize)]
struct ResourceChange {
    address: String,
    #[serde(default)]
    mode: String,
    #[serde(rename = "type")]
    type_name: String,
    #[serde(default)]
    name: String,
    change: Change,
}

#[derive(Deserialize)]
struct Change {
    #[serde(default)]
    actions: Vec<String>,
    #[serde(default)]
    before: Value,
    #[serde(default)]
    after: Value,
    #[serde(default)]
    after_unknown: Value,
}

/// One managed resource instance that will exist after apply.
#[derive(Debug)]
struct Planned {
    address: String,
    /// Module-qualified address without instance keys, as used in `configuration`.
    config_addr: String,
    index_key: Option<String>,
    type_name: String,
    name: String,
    actions: Vec<String>,
    before: Value,
    after: Value,
    unknown: Value,
    line: Option<usize>,
}

impl Planned {
    fn str(&self, key: &str) -> Option<&str> {
        self.after.get(key).and_then(Value::as_str)
    }

    fn bool(&self, key: &str) -> Option<bool> {
        self.after.get(key).and_then(Value::as_bool)
    }

    fn is_unknown(&self, key: &str) -> bool {
        self.unknown
            .get(key)
            .is_some_and(|v| v == &Value::Bool(true))
    }

    /// First element of a nested block list (`metadata_options[0]`).
    fn block(&self, key: &str) -> Option<&Value> {
        first(&self.after, key)
    }
}

fn first<'a>(v: &'a Value, key: &str) -> Option<&'a Value> {
    v.get(key).and_then(Value::as_array).and_then(|a| a.first())
}

fn s<'a>(v: &'a Value, key: &str) -> Option<&'a str> {
    v.get(key).and_then(Value::as_str).filter(|s| !s.is_empty())
}

fn b(v: &Value, key: &str) -> Option<bool> {
    v.get(key).and_then(Value::as_bool)
}

fn port(v: &Value, key: &str) -> Option<u16> {
    v.get(key)
        .and_then(Value::as_i64)
        .and_then(|n| u16::try_from(n).ok())
}

fn strs(v: &Value, key: &str) -> Vec<String> {
    v.get(key)
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

fn array<'a>(v: &'a Value, key: &str) -> &'a [Value] {
    v.get(key)
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[])
}

/// Split `module.a["x"].aws_s3_bucket.b[0]` into (`module.a.aws_s3_bucket.b`, Some("0")).
fn strip_indexes(addr: &str) -> (String, Option<String>) {
    let mut out = String::with_capacity(addr.len());
    let mut key = None;
    let mut depth = 0;
    let mut in_str = false;
    let mut current = String::new();
    for c in addr.chars() {
        match (c, depth, in_str) {
            ('[', 0, _) => {
                depth = 1;
                current.clear();
            }
            ('"', 1, _) => in_str = !in_str,
            (']', 1, false) => {
                depth = 0;
                key = Some(current.clone());
            }
            (_, 1, _) => current.push(c),
            _ => out.push(c),
        }
    }
    (out, key)
}

/// Expression references from the `configuration` block, keyed by resource config address.
#[derive(Default)]
struct ConfigIndex {
    /// config_addr -> attribute -> referenced resource config addresses
    refs: HashMap<String, HashMap<String, Vec<String>>>,
    /// config_addr -> every resource referenced anywhere in its expressions
    all_refs: HashMap<String, Vec<String>>,
    /// config_addr -> (module prefix, raw `expressions` object)
    exprs: HashMap<String, (String, Value)>,
}

impl ConfigIndex {
    fn build(configuration: &Value) -> Self {
        let mut idx = Self::default();
        if let Some(root) = configuration.get("root_module") {
            idx.walk(root, "");
        }
        idx
    }

    fn walk(&mut self, module: &Value, prefix: &str) {
        for r in array(module, "resources") {
            let Some(addr) = s(r, "address") else {
                continue;
            };
            let addr = format!("{prefix}{addr}");
            let mut by_attr = HashMap::new();
            let mut all = Vec::new();
            if let Some(exprs) = r.get("expressions").and_then(Value::as_object) {
                for (attr, expr) in exprs {
                    let direct: Vec<String> = strs(expr, "references")
                        .iter()
                        .filter_map(|r| normalize_ref(r, prefix))
                        .collect();
                    by_attr.insert(attr.clone(), direct);
                    collect_refs(expr, prefix, &mut all);
                }
            }
            self.refs.insert(addr.clone(), by_attr);
            self.all_refs.insert(addr.clone(), all);
            if let Some(e) = r.get("expressions") {
                self.exprs.insert(addr, (prefix.to_string(), e.clone()));
            }
        }
        if let Some(calls) = module.get("module_calls").and_then(Value::as_object) {
            for (name, call) in calls {
                if let Some(m) = call.get("module") {
                    self.walk(m, &format!("{prefix}module.{name}."));
                }
            }
        }
    }

    fn refs_of(&self, config_addr: &str, attr: &str) -> &[String] {
        self.refs
            .get(config_addr)
            .and_then(|m| m.get(attr))
            .map(Vec::as_slice)
            .unwrap_or(&[])
    }

    /// Every resource referenced anywhere under `attr` (including nested blocks).
    fn refs_under(&self, config_addr: &str, attr: &str) -> Vec<String> {
        let mut out = Vec::new();
        if let Some((prefix, e)) = self.exprs.get(config_addr) {
            if let Some(v) = e.get(attr) {
                collect_refs(v, prefix, &mut out);
            }
        }
        out
    }

    fn expressions(&self, config_addr: &str) -> Option<&(String, Value)> {
        self.exprs.get(config_addr)
    }

    fn all_refs_of(&self, config_addr: &str) -> &[String] {
        self.all_refs
            .get(config_addr)
            .map(Vec::as_slice)
            .unwrap_or(&[])
    }
}

fn collect_refs(v: &Value, prefix: &str, out: &mut Vec<String>) {
    match v {
        Value::Object(m) => {
            for (k, child) in m {
                if k == "references" {
                    for r in child
                        .as_array()
                        .into_iter()
                        .flatten()
                        .filter_map(Value::as_str)
                    {
                        if let Some(n) = normalize_ref(r, prefix) {
                            if !out.contains(&n) {
                                out.push(n);
                            }
                        }
                    }
                } else {
                    collect_refs(child, prefix, out);
                }
            }
        }
        Value::Array(a) => a.iter().for_each(|c| collect_refs(c, prefix, out)),
        _ => {}
    }
}

/// `aws_s3_bucket.b[0].id` -> `aws_s3_bucket.b`; ignores vars, locals, module outputs, etc.
fn normalize_ref(r: &str, prefix: &str) -> Option<String> {
    let (stripped, _) = strip_indexes(r);
    let parts: Vec<&str> = stripped.split('.').collect();
    let first = *parts.first()?;
    if matches!(
        first,
        "var" | "local" | "each" | "count" | "path" | "self" | "module" | "terraform"
    ) {
        return None;
    }
    let n = if first == "data" { 3 } else { 2 };
    (parts.len() >= n).then(|| format!("{prefix}{}", parts[..n].join(".")))
}

/// Well-known AWS managed policies, so attachments can be evaluated without fetching them.
fn aws_managed_policy_document(arn: &str) -> Option<PolicyDocument> {
    let name = arn.rsplit('/').next()?;
    let doc = match name {
        "AdministratorAccess" => json!({"Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": "*", "Resource": "*"}]}),
        "IAMFullAccess" => json!({"Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": ["iam:*", "organizations:DescribeAccount"], "Resource": "*"}]}),
        "PowerUserAccess" => json!({"Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "NotAction": ["iam:*", "organizations:*", "account:*"], "Resource": "*"}]}),
        _ => return None,
    };
    serde_json::from_value(doc).ok()
}

struct Loader<'a> {
    file: &'a str,
    planned: Vec<Planned>,
    /// Data sources whose read is deferred to apply (`resource_changes` with mode `data`).
    data: Vec<Planned>,
    /// Data sources already read during planning (`prior_state`), by config address.
    prior_data: HashMap<String, Value>,
    config: ConfigIndex,
}

/// Parse a plan JSON document into normalised resources.
pub fn load(text: &str, file: &str) -> anyhow::Result<Vec<Resource>> {
    let plan: Plan = serde_json::from_str(text)?;
    let rc_offset = text.find("\"resource_changes\"").unwrap_or(0);
    let (data_changes, managed): (Vec<ResourceChange>, Vec<ResourceChange>) = plan
        .resource_changes
        .into_iter()
        .filter(|rc| rc.change.actions != ["delete"])
        .partition(|rc| rc.mode == "data");
    let to_planned = |rc: ResourceChange| {
        let (config_addr, index_key) = strip_indexes(&rc.address);
        let line = serde_json::to_string(&rc.address)
            .ok()
            .and_then(|needle| text[rc_offset..].find(&needle))
            .map(|pos| line_of(text, rc_offset + pos));
        Planned {
            address: rc.address,
            config_addr,
            index_key,
            type_name: rc.type_name,
            name: rc.name,
            actions: rc.change.actions,
            before: rc.change.before,
            after: rc.change.after,
            unknown: rc.change.after_unknown,
            line,
        }
    };
    let data = data_changes.into_iter().map(&to_planned).collect();
    let mut prior_data = HashMap::new();
    if let Some(root) = plan.prior_state.pointer("/values/root_module") {
        collect_prior_data(root, &mut prior_data);
    }
    let planned = managed.into_iter().map(&to_planned).collect();
    let loader = Loader {
        file,
        planned,
        data,
        prior_data,
        config: ConfigIndex::build(&plan.configuration),
    };
    Ok(loader.run())
}

impl Loader<'_> {
    /// Indices of planned resources of `types` that `p.attr` points at, via a literal value
    /// matching one of `match_keys` on the target, or via a configuration reference.
    fn targets(&self, p: &Planned, attr: &str, types: &[&str], match_keys: &[&str]) -> Vec<usize> {
        let literals: Vec<String> = match p.after.get(attr) {
            Some(Value::String(v)) if !v.is_empty() => vec![v.clone()],
            Some(Value::Array(a)) => a
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect(),
            _ => Vec::new(),
        };
        let mut found: Vec<usize> = self
            .planned
            .iter()
            .enumerate()
            .filter(|(_, q)| types.contains(&q.type_name.as_str()))
            .filter(|(_, q)| {
                match_keys
                    .iter()
                    .any(|k| q.str(k).is_some_and(|v| literals.iter().any(|l| l == v)))
            })
            .map(|(i, _)| i)
            .collect();
        if found.is_empty() {
            let refs = self.config.refs_of(&p.config_addr, attr);
            found = self.by_config_refs(p, refs, types);
        }
        found
    }

    fn by_config_refs(&self, p: &Planned, refs: &[String], types: &[&str]) -> Vec<usize> {
        let found: Vec<usize> = self
            .planned
            .iter()
            .enumerate()
            .filter(|(_, q)| types.contains(&q.type_name.as_str()) && refs.contains(&q.config_addr))
            .map(|(i, _)| i)
            .collect();
        // With count/for_each on both sides, pair instances with the same key.
        if found.len() > 1 && p.index_key.is_some() {
            let same: Vec<usize> = found
                .iter()
                .copied()
                .filter(|i| self.planned[*i].index_key == p.index_key)
                .collect();
            if !same.is_empty() {
                return same;
            }
        }
        found
    }

    fn resource(&self, p: &Planned, name: String, spec: Spec) -> Resource {
        Resource {
            id: p.address.clone(),
            type_name: p.type_name.clone(),
            name,
            origin: Origin::Terraform {
                address: p.address.clone(),
                actions: p.actions.clone(),
            },
            location: Location {
                file: self.file.to_string(),
                line: p.line,
            },
            spec,
            unknown: unknown_keys(&p.unknown),
            raw: p.after.clone(),
        }
    }

    fn run(&self) -> Vec<Resource> {
        let mut out = Vec::new();
        let mut consumed: BTreeSet<usize> = BTreeSet::new();

        out.extend(self.accounts(&mut consumed));
        let buckets = self.s3_buckets(&mut consumed);
        out.extend(buckets);
        let (sgs, sg_map) = self.security_groups(&mut consumed);
        out.extend(sgs);
        out.extend(self.rds(&sg_map, &mut consumed));
        out.extend(self.compute(&mut consumed));
        out.extend(self.network_topology(&mut consumed));
        out.extend(self.iam(&mut consumed));
        out.extend(self.logging_and_eks(&mut consumed));

        // Everything else stays visible to Rego as unmodelled resources.
        for (i, p) in self.planned.iter().enumerate() {
            if !consumed.contains(&i) && !out.iter().any(|r: &Resource| r.id == p.address) {
                out.push(self.resource(p, p.name.clone(), Spec::Unmodelled));
            }
        }
        out
    }

    fn of_type<'s>(&'s self, ty: &'s str) -> impl Iterator<Item = (usize, &'s Planned)> + 's {
        self.planned
            .iter()
            .enumerate()
            .filter(move |(_, p)| p.type_name == ty)
    }

    fn account_pab(&self) -> Option<Sourced<PublicAccessBlock>> {
        self.of_type("aws_s3_account_public_access_block")
            .next()
            .map(|(_, p)| Sourced::new(pab_from(&p.after), &p.address))
    }

    fn ebs_default(&self) -> Option<bool> {
        self.of_type("aws_ebs_encryption_by_default")
            .next()
            .map(|(_, p)| p.bool("enabled").unwrap_or(true))
    }

    fn accounts(&self, consumed: &mut BTreeSet<usize>) -> Vec<Resource> {
        let mut out = Vec::new();
        for (i, p) in self.of_type("aws_s3_account_public_access_block") {
            consumed.insert(i);
            let acct = AwsAccount {
                account_id: s(&p.after, "account_id").map(str::to_string),
                s3_public_access_block: Some(Sourced::new(pab_from(&p.after), &p.address)),
                ..Default::default()
            };
            out.push(self.resource(p, "account".into(), Spec::AwsAccount(acct)));
        }
        for (i, p) in self.of_type("aws_ebs_encryption_by_default") {
            consumed.insert(i);
            let acct = AwsAccount {
                ebs_encryption_by_default: Some(p.bool("enabled").unwrap_or(true)),
                ..Default::default()
            };
            out.push(self.resource(p, "account".into(), Spec::AwsAccount(acct)));
        }
        out
    }

    // -----------------------------------------------------------------------------------------
    // S3
    // -----------------------------------------------------------------------------------------

    fn s3_buckets(&self, consumed: &mut BTreeSet<usize>) -> Vec<Resource> {
        const BUCKET: &[&str] = &["aws_s3_bucket"];
        let account_pab = self.account_pab();
        // bucket key (planned index or external bucket name) -> (resource, spec)
        let mut buckets: BTreeMap<String, (Resource, S3Bucket)> = BTreeMap::new();

        for (i, p) in self.of_type("aws_s3_bucket") {
            consumed.insert(i);
            let name = p.str("bucket").unwrap_or(&p.address).to_string();
            let mut bucket = S3Bucket {
                name: name.clone(),
                account_public_access_block: account_pab.clone(),
                ..Default::default()
            };
            // Legacy inline arguments (AWS provider < v4 style).
            if let Some(doc) = p.after.get("policy").and_then(PolicyDocument::from_value) {
                bucket.policy = Some(Sourced::new(doc, format!("{}.policy", p.address)));
            }
            if let Some(acl) = p.str("acl") {
                bucket.acl = Some(Sourced::new(
                    BucketAcl {
                        canned: Some(acl.to_string()),
                        grants: Vec::new(),
                    },
                    format!("{}.acl", p.address),
                ));
            }
            let inline_grants: Vec<AclGrant> = array(&p.after, "grant")
                .iter()
                .flat_map(|g| {
                    strs(g, "permissions")
                        .into_iter()
                        .map(move |perm| AclGrant {
                            grantee_type: s(g, "type").unwrap_or("").to_string(),
                            uri: s(g, "uri").map(str::to_string),
                            permission: perm,
                        })
                })
                .collect();
            if !inline_grants.is_empty() {
                bucket.acl = Some(Sourced::new(
                    BucketAcl {
                        canned: None,
                        grants: inline_grants,
                    },
                    format!("{}.grant", p.address),
                ));
            }
            if let Some(enc) = sse_from_rules(
                p.block("server_side_encryption_configuration")
                    .map(|c| array(c, "rule"))
                    .unwrap_or(&[]),
            ) {
                bucket.encryption = Some(Sourced::new(enc, &p.address));
            }
            let res = self.resource(p, name, Spec::Unmodelled);
            buckets.insert(p.address.clone(), (res, bucket));
        }

        let companions = [
            "aws_s3_bucket_policy",
            "aws_s3_bucket_acl",
            "aws_s3_bucket_public_access_block",
            "aws_s3_bucket_server_side_encryption_configuration",
            "aws_s3_bucket_ownership_controls",
            "aws_s3_object",
            "aws_s3_bucket_object",
        ];
        for p in self
            .planned
            .iter()
            .filter(|p| companions.contains(&p.type_name.as_str()))
        {
            let targets = self.targets(p, "bucket", BUCKET, &["bucket", "id"]);
            let keys: Vec<String> = if targets.is_empty() {
                // Bucket managed elsewhere: synthesise it from the literal name.
                match p.str("bucket") {
                    Some(name) => {
                        let key = format!("s3://{name}");
                        buckets.entry(key.clone()).or_insert_with(|| {
                            let mut res = self.resource(p, name.to_string(), Spec::Unmodelled);
                            res.id = key.clone();
                            res.type_name = "aws_s3_bucket".into();
                            res.raw = json!({ "bucket": name, "managed_outside_plan": true });
                            (
                                res,
                                S3Bucket {
                                    name: name.to_string(),
                                    account_public_access_block: account_pab.clone(),
                                    ..Default::default()
                                },
                            )
                        });
                        vec![key]
                    }
                    None => continue,
                }
            } else {
                targets
                    .iter()
                    .map(|t| self.planned[*t].address.clone())
                    .collect()
            };
            for key in keys {
                let Some((res, bucket)) = buckets.get_mut(&key) else {
                    continue;
                };
                apply_companion(p, res, bucket);
            }
        }

        buckets
            .into_values()
            .map(|(mut res, mut bucket)| {
                // Since April 2023, S3 creates every new bucket with all four Block Public Access
                // settings on and ACLs disabled (BucketOwnerEnforced). Model that default so a
                // brand-new bucket is not reported for settings it will in fact have.
                let created = matches!(&res.origin, Origin::Terraform { actions, .. } if actions == &["create"]);
                if created && res.raw.get("managed_outside_plan").is_none() {
                    if bucket.public_access_block.is_none() {
                        bucket.public_access_block = Some(Sourced::new(
                            PublicAccessBlock::ALL_ON,
                            "S3 default for new buckets (all settings on since 2023-04)",
                        ));
                    }
                    if bucket.object_ownership.is_none() {
                        bucket.object_ownership = Some("BucketOwnerEnforced".into());
                    }
                }
                res.spec = Spec::S3Bucket(bucket);
                res
            })
            .collect()
    }

    // -----------------------------------------------------------------------------------------
    // Security groups
    // -----------------------------------------------------------------------------------------

    /// A prefix list referenced by literal id; entries are known if the list is in the plan.
    fn prefix_list_by_id(&self, id: &str) -> PrefixListRef {
        self.of_type("aws_ec2_managed_prefix_list")
            .find(|(_, q)| q.str("id") == Some(id))
            .map(|(_, q)| prefix_ref(q, id))
            .unwrap_or(PrefixListRef {
                id: id.to_string(),
                entries: None,
            })
    }

    /// Resolve prefix lists from literal ids, falling back to configuration references (the id
    /// of a prefix list created in the same plan is unknown until apply).
    fn resolve_prefix_lists(
        &self,
        p: &Planned,
        attr: &str,
        known: Vec<String>,
    ) -> Vec<PrefixListRef> {
        let mut out: Vec<PrefixListRef> =
            known.iter().map(|id| self.prefix_list_by_id(id)).collect();
        if out.is_empty() {
            let mut refs = self.config.refs_of(&p.config_addr, attr).to_vec();
            if refs.is_empty() {
                refs = self.config.all_refs_of(&p.config_addr).to_vec();
            }
            out = self
                .by_config_refs(p, &refs, &["aws_ec2_managed_prefix_list"])
                .into_iter()
                .map(|i| prefix_ref(&self.planned[i], &self.planned[i].address))
                .collect();
        }
        out
    }

    fn security_groups(
        &self,
        consumed: &mut BTreeSet<usize>,
    ) -> (Vec<Resource>, HashMap<usize, Vec<IngressRule>>) {
        let mut groups: BTreeMap<usize, (Resource, SecurityGroup)> = BTreeMap::new();
        for (i, p) in self.of_type("aws_security_group") {
            consumed.insert(i);
            let mut sg = SecurityGroup {
                group_id: p.str("id").map(str::to_string),
                name: p.str("name").unwrap_or(&p.name).to_string(),
                vpc_id: p.str("vpc_id").map(str::to_string),
                ingress: Vec::new(),
            };
            for (n, rule) in array(&p.after, "ingress").iter().enumerate() {
                let pls = strs(rule, "prefix_list_ids");
                let pl_unknown = unknown_at(&p.unknown, &format!("/ingress/{n}/prefix_list_ids"));
                let prefix_lists = if !pls.is_empty() {
                    pls.iter().map(|id| self.prefix_list_by_id(id)).collect()
                } else if pl_unknown {
                    self.resolve_prefix_lists(p, "ingress", Vec::new())
                } else {
                    Vec::new()
                };
                sg.ingress.push(IngressRule {
                    protocol: s(rule, "protocol").unwrap_or("-1").to_string(),
                    from_port: port(rule, "from_port"),
                    to_port: port(rule, "to_port"),
                    cidrs: [strs(rule, "cidr_blocks"), strs(rule, "ipv6_cidr_blocks")].concat(),
                    prefix_lists,
                    source_security_groups: strs(rule, "security_groups"),
                    description: s(rule, "description").map(str::to_string),
                    source: format!("{}.ingress[{n}]", p.address),
                });
            }
            let res = self.resource(p, sg.name.clone(), Spec::Unmodelled);
            groups.insert(i, (res, sg));
        }

        let mut standalone = Vec::new();
        for (i, p) in self.planned.iter().enumerate() {
            let rule = match p.type_name.as_str() {
                "aws_security_group_rule" if p.str("type") == Some("ingress") => {
                    let mut sources = Vec::new();
                    if let Some(sg) = p.str("source_security_group_id") {
                        sources.push(sg.to_string());
                    }
                    if p.bool("self") == Some(true) {
                        sources.push("self".into());
                    }
                    IngressRule {
                        protocol: p.str("protocol").unwrap_or("-1").to_string(),
                        from_port: port(&p.after, "from_port"),
                        to_port: port(&p.after, "to_port"),
                        cidrs: [
                            strs(&p.after, "cidr_blocks"),
                            strs(&p.after, "ipv6_cidr_blocks"),
                        ]
                        .concat(),
                        prefix_lists: if p.after.get("prefix_list_ids").is_some()
                            || !self
                                .config
                                .refs_of(&p.config_addr, "prefix_list_ids")
                                .is_empty()
                        {
                            self.resolve_prefix_lists(
                                p,
                                "prefix_list_ids",
                                strs(&p.after, "prefix_list_ids"),
                            )
                        } else {
                            Vec::new()
                        },
                        source_security_groups: sources,
                        description: p.str("description").map(str::to_string),
                        source: p.address.clone(),
                    }
                }
                "aws_vpc_security_group_ingress_rule" => {
                    let pl_known: Vec<String> = p
                        .str("prefix_list_id")
                        .map(str::to_string)
                        .into_iter()
                        .collect();
                    let has_pl = !pl_known.is_empty()
                        || p.is_unknown("prefix_list_id")
                        || !self
                            .config
                            .refs_of(&p.config_addr, "prefix_list_id")
                            .is_empty();
                    IngressRule {
                        protocol: p.str("ip_protocol").unwrap_or("-1").to_string(),
                        from_port: port(&p.after, "from_port"),
                        to_port: port(&p.after, "to_port"),
                        cidrs: ["cidr_ipv4", "cidr_ipv6"]
                            .iter()
                            .filter_map(|k| p.str(k).map(str::to_string))
                            .collect(),
                        prefix_lists: if has_pl {
                            self.resolve_prefix_lists(p, "prefix_list_id", pl_known)
                        } else {
                            Vec::new()
                        },
                        source_security_groups: p
                            .str("referenced_security_group_id")
                            .map(str::to_string)
                            .into_iter()
                            .collect(),
                        description: p.str("description").map(str::to_string),
                        source: p.address.clone(),
                    }
                }
                _ => continue,
            };
            let targets = self.targets(p, "security_group_id", &["aws_security_group"], &["id"]);
            if targets.is_empty() {
                // Rule attached to a group managed outside this plan: report on the rule itself.
                consumed.insert(i);
                let sg = SecurityGroup {
                    group_id: p.str("security_group_id").map(str::to_string),
                    name: p.str("security_group_id").unwrap_or(&p.address).to_string(),
                    vpc_id: None,
                    ingress: vec![rule],
                };
                standalone.push(self.resource(p, sg.name.clone(), Spec::SecurityGroup(sg)));
            } else {
                for t in targets {
                    if let Some((_, sg)) = groups.get_mut(&t) {
                        sg.ingress.push(rule.clone());
                    }
                }
            }
        }

        let sg_map = groups
            .iter()
            .map(|(i, (_, sg))| (*i, sg.ingress.clone()))
            .collect();
        let mut out: Vec<Resource> = groups
            .into_values()
            .map(|(mut res, sg)| {
                res.spec = Spec::SecurityGroup(sg);
                res
            })
            .collect();
        out.extend(standalone);
        (out, sg_map)
    }

    // -----------------------------------------------------------------------------------------
    // RDS
    // -----------------------------------------------------------------------------------------

    fn rds(
        &self,
        sg_map: &HashMap<usize, Vec<IngressRule>>,
        consumed: &mut BTreeSet<usize>,
    ) -> Vec<Resource> {
        let mut out = Vec::new();
        for (i, p) in self.planned.iter().enumerate() {
            let is_cluster = match p.type_name.as_str() {
                "aws_db_instance" | "aws_rds_cluster_instance" => false,
                "aws_rds_cluster" => true,
                _ => continue,
            };
            consumed.insert(i);
            let identifier = p
                .str("identifier")
                .or_else(|| p.str("cluster_identifier"))
                .unwrap_or(&p.name)
                .to_string();
            let engine = p.str("engine").map(str::to_string);
            let mut security_groups: Vec<SecurityGroupRef> = self
                .targets(
                    p,
                    "vpc_security_group_ids",
                    &["aws_security_group"],
                    &["id"],
                )
                .into_iter()
                .map(|t| SecurityGroupRef {
                    id: self.planned[t].address.clone(),
                    ingress: sg_map.get(&t).cloned(),
                })
                .collect();
            if security_groups.is_empty() {
                security_groups = strs(&p.after, "vpc_security_group_ids")
                    .into_iter()
                    .map(|id| SecurityGroupRef { id, ingress: None })
                    .collect();
            }
            let rds = RdsInstance {
                identifier: identifier.clone(),
                port: port(&p.after, "port")
                    .filter(|p| *p != 0)
                    .or_else(|| default_db_port(engine.as_deref())),
                engine,
                publicly_accessible: if p.type_name == "aws_rds_cluster" {
                    None
                } else {
                    Some(p.bool("publicly_accessible").unwrap_or(false))
                },
                storage_encrypted: if p.type_name == "aws_rds_cluster_instance"
                    || p.is_unknown("storage_encrypted")
                {
                    None
                } else {
                    Some(p.bool("storage_encrypted").unwrap_or(false))
                },
                is_cluster,
                security_groups,
            };
            out.push(self.resource(p, identifier, Spec::RdsInstance(rds)));
        }
        out
    }

    // -----------------------------------------------------------------------------------------
    // EC2 / EBS
    // -----------------------------------------------------------------------------------------

    fn compute(&self, consumed: &mut BTreeSet<usize>) -> Vec<Resource> {
        let ebs_default = self.ebs_default();
        // Elastic IPs: instance planned index -> EIP address.
        let mut eips: HashMap<usize, String> = HashMap::new();
        for (_, e) in self.of_type("aws_eip") {
            for t in self.targets(e, "instance", &["aws_instance"], &["id"]) {
                eips.insert(t, e.address.clone());
            }
        }
        for (_, e) in self.of_type("aws_eip_association") {
            for t in self.targets(e, "instance_id", &["aws_instance"], &["id"]) {
                eips.insert(t, e.address.clone());
            }
        }
        let mut out = Vec::new();
        for (i, p) in self.planned.iter().enumerate() {
            match p.type_name.as_str() {
                "aws_instance" | "aws_launch_template" => {
                    consumed.insert(i);
                    let md = p.block("metadata_options");
                    let lt = p.type_name == "aws_launch_template";
                    let mut inst = Ec2Instance {
                        instance_id: p.str("id").map(str::to_string),
                        http_tokens: md.and_then(|m| s(m, "http_tokens")).map(str::to_string),
                        http_endpoint: md.and_then(|m| s(m, "http_endpoint")).map(str::to_string),
                        is_launch_template: lt,
                        root_volume_encrypted: p
                            .block("root_block_device")
                            .and_then(|r| b(r, "encrypted")),
                        ..Default::default()
                    };
                    let nics = array(&p.after, "network_interfaces");
                    // Security groups.
                    let mut sg_literals = strs(&p.after, "vpc_security_group_ids");
                    for n in nics {
                        sg_literals.extend(strs(n, "security_groups"));
                    }
                    let mut sgs = self.refs_list(
                        p,
                        sg_literals,
                        &["vpc_security_group_ids", "network_interfaces"],
                        &["aws_security_group"],
                        &["id"],
                    );
                    let names = [
                        strs(&p.after, "security_groups"),
                        strs(&p.after, "security_group_names"),
                    ]
                    .concat();
                    sgs.extend(self.refs_list(
                        p,
                        names,
                        &["security_groups", "security_group_names"],
                        &["aws_security_group"],
                        &["name"],
                    ));
                    dedup(&mut sgs);
                    inst.security_groups = sgs;
                    // Subnets.
                    let mut subnet_literals: Vec<String> =
                        p.str("subnet_id").map(str::to_string).into_iter().collect();
                    for n in nics {
                        subnet_literals.extend(s(n, "subnet_id").map(str::to_string));
                    }
                    inst.subnets = self.refs_list(
                        p,
                        subnet_literals,
                        &["subnet_id", "network_interfaces"],
                        &["aws_subnet"],
                        &["id"],
                    );
                    // Public address.
                    inst.associate_public_ip =
                        p.bool("associate_public_ip_address").or_else(|| {
                            nics.iter()
                                .find_map(|n| match n.get("associate_public_ip_address") {
                                    Some(Value::Bool(v)) => Some(*v),
                                    Some(Value::String(v)) if v == "true" => Some(true),
                                    Some(Value::String(v)) if v == "false" => Some(false),
                                    _ => None,
                                })
                        });
                    if let Some(eip) = eips.get(&i) {
                        inst.public_ip = Some(Sourced::new("Elastic IP".to_string(), eip));
                    } else if let Some(ip) = p.str("public_ip") {
                        inst.public_ip = Some(Sourced::new(
                            ip.to_string(),
                            format!("{}.public_ip", p.address),
                        ));
                    }
                    // Instance profile and its role.
                    let (profile, role) = self.instance_profile(p);
                    inst.instance_profile = profile;
                    inst.role = role;
                    if !lt {
                        let ltb = p.block("launch_template");
                        let lits: Vec<String> = ltb
                            .into_iter()
                            .flat_map(|b| [s(b, "id"), s(b, "name")])
                            .flatten()
                            .map(str::to_string)
                            .collect();
                        inst.launch_template = self
                            .refs_list(
                                p,
                                lits,
                                &["launch_template"],
                                &["aws_launch_template"],
                                &["id", "name"],
                            )
                            .into_iter()
                            .next();
                    }
                    inst.user_data = user_data(p);
                    // Tags the instance will carry.
                    for spec in array(&p.after, "tag_specifications") {
                        if s(spec, "resource_type") == Some("instance") {
                            inst.tags.extend(string_map(spec.get("tags")));
                        }
                    }
                    for (k, v) in string_map(p.after.get("tags")) {
                        inst.tags.entry(k).or_insert(v);
                    }
                    let name = p
                        .after
                        .pointer("/tags/Name")
                        .and_then(Value::as_str)
                        .or_else(|| p.str("name"))
                        .unwrap_or(&p.name)
                        .to_string();
                    out.push(self.resource(p, name, Spec::Ec2Instance(inst)));
                }
                "aws_ebs_volume" => {
                    consumed.insert(i);
                    let vol = EbsVolume {
                        volume_id: p.str("id").map(str::to_string),
                        encrypted: if p.is_unknown("encrypted") {
                            None
                        } else {
                            p.bool("encrypted")
                        },
                        account_default_encryption: ebs_default,
                    };
                    out.push(self.resource(p, p.name.clone(), Spec::EbsVolume(vol)));
                }
                _ => {}
            }
        }
        out
    }

    /// Instance profile (as written) and the role behind it (resource id or role name).
    fn instance_profile(&self, p: &Planned) -> (Option<String>, Option<String>) {
        const PROFILE: &[&str] = &["aws_iam_instance_profile"];
        let literals: Vec<String> = match p.after.get("iam_instance_profile") {
            Some(Value::String(v)) if !v.is_empty() => vec![v.clone()],
            Some(Value::Array(a)) => a
                .first()
                .into_iter()
                .flat_map(|b| [s(b, "name"), s(b, "arn")])
                .flatten()
                .map(str::to_string)
                .collect(),
            _ => Vec::new(),
        };
        let profile = self
            .refs_list(
                p,
                literals,
                &["iam_instance_profile"],
                PROFILE,
                &["name", "arn", "id"],
            )
            .into_iter()
            .next();
        let Some(profile) = profile else {
            return (None, None);
        };
        let role = self
            .planned
            .iter()
            .find(|q| q.address == profile && q.type_name == PROFILE[0])
            .and_then(|q| {
                let lit: Vec<String> = q.str("role").map(str::to_string).into_iter().collect();
                self.refs_list(q, lit, &["role"], &["aws_iam_role"], &["name", "id"])
                    .into_iter()
                    .next()
            });
        (Some(profile), role)
    }

    /// Resolve references to other resources: literal values matching `keys` on a planned
    /// resource of `types` become that resource's address, unmatched literals are kept as-is, and
    /// values unknown at plan time are resolved through configuration references under `attrs`.
    fn refs_list(
        &self,
        p: &Planned,
        literals: Vec<String>,
        attrs: &[&str],
        types: &[&str],
        keys: &[&str],
    ) -> Vec<String> {
        let mut out: Vec<String> = literals
            .iter()
            .filter(|l| !l.is_empty())
            .map(|l| {
                self.planned
                    .iter()
                    .filter(|q| types.contains(&q.type_name.as_str()))
                    .find(|q| keys.iter().any(|k| q.str(k) == Some(l.as_str())))
                    .map(|q| q.address.clone())
                    .unwrap_or_else(|| l.clone())
            })
            .collect();
        if out.is_empty() {
            for attr in attrs {
                let refs = self.config.refs_under(&p.config_addr, attr);
                out.extend(
                    self.by_config_refs(p, &refs, types)
                        .into_iter()
                        .map(|i| self.planned[i].address.clone()),
                );
            }
        }
        dedup(&mut out);
        out
    }

    // -----------------------------------------------------------------------------------------
    // Network topology (subnets, routing, load balancers, target groups, ASGs)
    // -----------------------------------------------------------------------------------------

    /// Default-route classification per route table (planned index).
    fn route_tables(&self) -> HashMap<usize, SubnetRouting> {
        const TABLES: &[&str] = &["aws_route_table", "aws_default_route_table"];
        // (table index, description of the default route target, is internet gateway)
        let mut defaults: HashMap<usize, Vec<(String, bool)>> = HashMap::new();
        let classify = |p: &Planned, route: &Value, attr: &str| -> Option<(String, bool)> {
            let gw = s(route, "gateway_id").unwrap_or("");
            if gw.starts_with("igw-") {
                return Some((gw.to_string(), true));
            }
            for k in [
                "nat_gateway_id",
                "transit_gateway_id",
                "vpc_peering_connection_id",
                "network_interface_id",
                "egress_only_gateway_id",
                "vpc_endpoint_id",
            ] {
                if let Some(v) = s(route, k) {
                    return Some((format!("{k} {v}"), false));
                }
            }
            if !gw.is_empty() {
                return Some((gw.to_string(), gw.starts_with("igw")));
            }
            let refs = self.config.refs_under(&p.config_addr, attr);
            if let Some(igw) = refs.iter().find(|r| r.contains("aws_internet_gateway.")) {
                return Some((igw.clone(), true));
            }
            refs.iter()
                .find(|r| r.contains("aws_nat_gateway.") || r.contains("aws_ec2_transit_gateway"))
                .map(|r| (r.clone(), false))
        };
        for (i, p) in self.planned.iter().enumerate() {
            if TABLES.contains(&p.type_name.as_str()) {
                let entry = defaults.entry(i).or_default();
                for route in array(&p.after, "route") {
                    let default = s(route, "cidr_block") == Some("0.0.0.0/0")
                        || s(route, "ipv6_cidr_block") == Some("::/0");
                    if default {
                        if let Some(c) = classify(p, route, "route") {
                            entry.push(c);
                        }
                    }
                }
            }
        }
        for (_, p) in self.of_type("aws_route") {
            let default = p.str("destination_cidr_block") == Some("0.0.0.0/0")
                || p.str("destination_ipv6_cidr_block") == Some("::/0");
            if !default {
                continue;
            }
            let attr = ["gateway_id", "nat_gateway_id", "transit_gateway_id"]
                .into_iter()
                .find(|a| !self.config.refs_of(&p.config_addr, a).is_empty() || p.str(a).is_some())
                .unwrap_or("gateway_id");
            let Some(c) = classify(p, &p.after, attr) else {
                continue;
            };
            for t in self.targets(p, "route_table_id", TABLES, &["id"]) {
                defaults.entry(t).or_default().push(c.clone());
            }
        }
        defaults
            .into_iter()
            .map(|(i, routes)| {
                let table = &self.planned[i].address;
                let routing = match routes.iter().find(|(_, igw)| *igw) {
                    Some((via, _)) => SubnetRouting::Public(format!("{table}: 0.0.0.0/0 -> {via}")),
                    None => match routes.first() {
                        Some((via, _)) => SubnetRouting::Private(format!(
                            "{table}: 0.0.0.0/0 -> {via}, no internet gateway"
                        )),
                        None => SubnetRouting::Private(format!("{table}: no default route")),
                    },
                };
                (i, routing)
            })
            .collect()
    }

    fn network_topology(&self, consumed: &mut BTreeSet<usize>) -> Vec<Resource> {
        let mut out = Vec::new();
        let tables = self.route_tables();
        // Subnet key (planned index or literal id) -> routing via associations.
        let mut assoc: HashMap<String, SubnetRouting> = HashMap::new();
        let mut external: Vec<(usize, String)> = Vec::new();
        for (_, a) in self.of_type("aws_route_table_association") {
            let Some(t) = self
                .targets(
                    a,
                    "route_table_id",
                    &["aws_route_table", "aws_default_route_table"],
                    &["id"],
                )
                .into_iter()
                .next()
            else {
                continue;
            };
            let Some(routing) = tables.get(&t) else {
                continue;
            };
            let subnets = self.targets(a, "subnet_id", &["aws_subnet"], &["id"]);
            if subnets.is_empty() {
                if let Some(id) = a.str("subnet_id") {
                    assoc.insert(id.to_string(), routing.clone());
                    external.push((t, id.to_string()));
                }
            }
            for sn in subnets {
                assoc.insert(self.planned[sn].address.clone(), routing.clone());
            }
        }
        for (i, p) in self.of_type("aws_subnet") {
            consumed.insert(i);
            let subnet = Subnet {
                subnet_id: p.str("id").map(str::to_string),
                vpc_id: p.str("vpc_id").map(str::to_string),
                cidr: p.str("cidr_block").map(str::to_string),
                map_public_ip_on_launch: p.bool("map_public_ip_on_launch"),
                routing: assoc.get(&p.address).cloned().unwrap_or_default(),
                tags: string_map(p.after.get("tags")),
            };
            let name = p
                .after
                .pointer("/tags/Name")
                .and_then(Value::as_str)
                .unwrap_or(&p.name)
                .to_string();
            out.push(self.resource(p, name, Spec::Subnet(subnet)));
        }
        // Subnets managed elsewhere but associated with a route table in this plan.
        for (t, id) in external {
            let p = &self.planned[t];
            let mut res = self.resource(
                p,
                id.clone(),
                Spec::Subnet(Subnet {
                    subnet_id: Some(id.clone()),
                    routing: assoc.get(&id).cloned().unwrap_or_default(),
                    ..Default::default()
                }),
            );
            res.id = id.clone();
            res.type_name = "aws_subnet".into();
            res.raw = json!({ "id": id, "managed_outside_plan": true });
            if !out.iter().any(|r: &Resource| r.id == res.id) {
                out.push(res);
            }
        }

        // Target groups and their registered targets.
        const TG: &[&str] = &["aws_lb_target_group", "aws_alb_target_group"];
        const LB: &[&str] = &["aws_lb", "aws_alb"];
        let mut tg_targets: HashMap<usize, Vec<String>> = HashMap::new();
        for (_, a) in self.planned.iter().enumerate().filter(|(_, p)| {
            matches!(
                p.type_name.as_str(),
                "aws_lb_target_group_attachment" | "aws_alb_target_group_attachment"
            )
        }) {
            let target: Vec<String> = a.str("target_id").map(str::to_string).into_iter().collect();
            let target = self.refs_list(a, target, &["target_id"], &["aws_instance"], &["id"]);
            for t in self.targets(a, "target_group_arn", TG, &["arn", "id"]) {
                tg_targets.entry(t).or_default().extend(target.clone());
            }
        }
        for (i, p) in self
            .planned
            .iter()
            .enumerate()
            .filter(|(_, p)| TG.contains(&p.type_name.as_str()))
        {
            consumed.insert(i);
            let tg = TargetGroup {
                name: p.str("name").unwrap_or(&p.name).to_string(),
                arn: p.str("arn").map(str::to_string),
                targets: tg_targets.remove(&i).unwrap_or_default(),
                load_balancers: Vec::new(),
            };
            out.push(self.resource(p, tg.name.clone(), Spec::TargetGroup(tg)));
        }

        // Listeners (and listener rules) connect load balancers to target groups.
        let mut lb_tgs: HashMap<usize, Vec<String>> = HashMap::new();
        let listener_tgs = |p: &Planned, attr: &str| -> Vec<String> {
            let mut lits = Vec::new();
            for a in array(&p.after, attr) {
                lits.extend(s(a, "target_group_arn").map(str::to_string));
                for f in array(a, "forward") {
                    for tg in array(f, "target_group") {
                        lits.extend(s(tg, "arn").map(str::to_string));
                    }
                }
            }
            self.refs_list(p, lits, &[attr], TG, &["arn", "id"])
        };
        let listeners: Vec<(usize, &Planned)> = self
            .planned
            .iter()
            .enumerate()
            .filter(|(_, p)| matches!(p.type_name.as_str(), "aws_lb_listener" | "aws_alb_listener"))
            .collect();
        for (_, l) in &listeners {
            let tgs = listener_tgs(l, "default_action");
            for lb in self.targets(l, "load_balancer_arn", LB, &["arn", "id"]) {
                lb_tgs.entry(lb).or_default().extend(tgs.clone());
            }
        }
        for (_, rule) in self.planned.iter().enumerate().filter(|(_, p)| {
            matches!(
                p.type_name.as_str(),
                "aws_lb_listener_rule" | "aws_alb_listener_rule"
            )
        }) {
            let tgs = listener_tgs(rule, "action");
            for (li, _) in self
                .targets(
                    rule,
                    "listener_arn",
                    &["aws_lb_listener", "aws_alb_listener"],
                    &["arn", "id"],
                )
                .into_iter()
                .filter_map(|li| listeners.iter().find(|(i, _)| *i == li))
            {
                for lb in self.targets(&self.planned[*li], "load_balancer_arn", LB, &["arn", "id"])
                {
                    lb_tgs.entry(lb).or_default().extend(tgs.clone());
                }
            }
        }
        for (i, p) in self.planned.iter().enumerate() {
            let classic = p.type_name == "aws_elb";
            if !LB.contains(&p.type_name.as_str()) && !classic {
                continue;
            }
            consumed.insert(i);
            let internet_facing = match p.bool("internal") {
                Some(internal) => Some(!internal),
                None if p.is_unknown("internal") => None,
                None => Some(true), // provider default: internal = false
            };
            let mut target_groups = lb_tgs.remove(&i).unwrap_or_default();
            dedup(&mut target_groups);
            let mut instances = Vec::new();
            if classic {
                instances = self.refs_list(
                    p,
                    strs(&p.after, "instances"),
                    &["instances"],
                    &["aws_instance"],
                    &["id"],
                );
                for (_, a) in self.of_type("aws_elb_attachment") {
                    if self
                        .targets(a, "elb", &["aws_elb"], &["name", "id"])
                        .contains(&i)
                    {
                        let inst: Vec<String> =
                            a.str("instance").map(str::to_string).into_iter().collect();
                        instances.extend(self.refs_list(
                            a,
                            inst,
                            &["instance"],
                            &["aws_instance"],
                            &["id"],
                        ));
                    }
                }
            }
            let lb = LoadBalancer {
                name: p.str("name").unwrap_or(&p.name).to_string(),
                arn: p.str("arn").map(str::to_string),
                kind: if classic {
                    "classic".into()
                } else {
                    p.str("load_balancer_type")
                        .unwrap_or("application")
                        .to_string()
                },
                internet_facing,
                security_groups: self.refs_list(
                    p,
                    strs(&p.after, "security_groups"),
                    &["security_groups"],
                    &["aws_security_group"],
                    &["id"],
                ),
                subnets: self.refs_list(
                    p,
                    strs(&p.after, "subnets"),
                    &["subnets"],
                    &["aws_subnet"],
                    &["id"],
                ),
                target_groups,
                instances,
            };
            out.push(self.resource(p, lb.name.clone(), Spec::LoadBalancer(lb)));
        }

        // Auto Scaling groups.
        let mut asg_tgs: HashMap<usize, Vec<String>> = HashMap::new();
        for (_, a) in self.of_type("aws_autoscaling_attachment") {
            let mut tgs: Vec<String> = Vec::new();
            for attr in ["lb_target_group_arn", "alb_target_group_arn"] {
                let lit: Vec<String> = a.str(attr).map(str::to_string).into_iter().collect();
                if !lit.is_empty() || !self.config.refs_of(&a.config_addr, attr).is_empty() {
                    tgs.extend(self.refs_list(a, lit, &[attr], TG, &["arn", "id"]));
                }
            }
            if let Some(elb) = a.str("elb") {
                tgs.push(elb.to_string());
            }
            for t in self.targets(
                a,
                "autoscaling_group_name",
                &["aws_autoscaling_group"],
                &["name", "id"],
            ) {
                asg_tgs.entry(t).or_default().extend(tgs.clone());
            }
        }
        for (i, p) in self.of_type("aws_autoscaling_group") {
            consumed.insert(i);
            let mut lt_lits: Vec<String> = Vec::new();
            if let Some(b) = p.block("launch_template") {
                lt_lits.extend(
                    [s(b, "id"), s(b, "name")]
                        .into_iter()
                        .flatten()
                        .map(str::to_string),
                );
            }
            if let Some(spec) = p
                .block("mixed_instances_policy")
                .and_then(|m| first(m, "launch_template"))
                .and_then(|l| first(l, "launch_template_specification"))
            {
                lt_lits.extend(
                    [
                        s(spec, "launch_template_id"),
                        s(spec, "launch_template_name"),
                    ]
                    .into_iter()
                    .flatten()
                    .map(str::to_string),
                );
            }
            let launch_template = self
                .refs_list(
                    p,
                    lt_lits,
                    &["launch_template", "mixed_instances_policy"],
                    &["aws_launch_template"],
                    &["id", "name"],
                )
                .into_iter()
                .next();
            let mut target_groups = self.refs_list(
                p,
                strs(&p.after, "target_group_arns"),
                &["target_group_arns"],
                TG,
                &["arn", "id"],
            );
            target_groups.extend(asg_tgs.remove(&i).unwrap_or_default());
            dedup(&mut target_groups);
            let asg = AutoScalingGroup {
                name: p.str("name").unwrap_or(&p.name).to_string(),
                launch_template,
                subnets: self.refs_list(
                    p,
                    strs(&p.after, "vpc_zone_identifier"),
                    &["vpc_zone_identifier"],
                    &["aws_subnet"],
                    &["id"],
                ),
                target_groups,
                load_balancers: self.refs_list(
                    p,
                    strs(&p.after, "load_balancers"),
                    &["load_balancers"],
                    &["aws_elb"],
                    &["name"],
                ),
            };
            out.push(self.resource(p, asg.name.clone(), Spec::AutoScalingGroup(asg)));
        }
        out
    }

    // -----------------------------------------------------------------------------------------
    // Policy documents (inline JSON, or rendered by an aws_iam_policy_document data source)
    // -----------------------------------------------------------------------------------------

    /// The policy document in `p.attr`: the literal JSON, or the `aws_iam_policy_document` data
    /// source it references (read at plan time, or reconstructed when its read is deferred).
    fn policy_attr(&self, p: &Planned, attr: &str) -> PolicySource {
        if let Some(doc) = p.after.get(attr).and_then(PolicyDocument::from_value) {
            return PolicySource::Known(Box::new(doc), format!("{}.{attr}", p.address));
        }
        for r in self.config.refs_under(&p.config_addr, attr) {
            if r.contains("data.aws_iam_policy_document.") {
                if let Some((doc, src)) = self.policy_document_data(&r, p.index_key.as_deref()) {
                    return PolicySource::Known(Box::new(doc), src);
                }
            }
        }
        if p.is_unknown(attr) {
            PolicySource::Unknown
        } else {
            PolicySource::Absent
        }
    }

    fn policy_document_data(
        &self,
        addr: &str,
        key: Option<&str>,
    ) -> Option<(PolicyDocument, String)> {
        if let Some(values) = self.prior_data.get(addr) {
            if let Some(doc) = values.get("json").and_then(PolicyDocument::from_value) {
                return Some((doc, format!("{addr}.json")));
            }
        }
        let candidates: Vec<&Planned> =
            self.data.iter().filter(|d| d.config_addr == addr).collect();
        let d = candidates
            .iter()
            .find(|d| d.index_key.as_deref() == key)
            .or_else(|| candidates.first());
        if let Some(d) = d {
            if let Some(doc) = d.after.get("json").and_then(PolicyDocument::from_value) {
                return Some((doc, format!("{}.json", d.address)));
            }
            let stmts = array(&d.after, "statement");
            if !stmts.is_empty() {
                let doc = self.document_from_statements(addr, stmts)?;
                return Some((
                    doc,
                    format!(
                        "{} (json known after apply; reconstructed from the planned statement blocks)",
                        d.address
                    ),
                ));
            }
        }
        // Last resort: the data source's configuration (constant values only).
        let (_, exprs) = self.config.expressions(addr)?;
        let stmts = config_values(exprs.get("statement")?);
        let doc = self.document_from_statements(addr, stmts.as_array()?)?;
        Some((
            doc,
            format!("{addr} (reconstructed from configuration; values from variables are unknown)"),
        ))
    }

    /// Render `aws_iam_policy_document` statement blocks as an IAM policy document. Principal
    /// identifiers that are unknown at plan time are resolved through references to an OIDC
    /// provider in the plan, or left as `(known after apply)`.
    fn document_from_statements(&self, addr: &str, stmts: &[Value]) -> Option<PolicyDocument> {
        let provider_arn = self.oidc_provider_arn(&self.config.refs_under(addr, "statement"));
        let list = |v: &Value, k: &str| -> Vec<String> { strs(v, k) };
        let mut out = Vec::new();
        for st in stmts {
            let mut m = serde_json::Map::new();
            if let Some(sid) = s(st, "sid") {
                m.insert("Sid".into(), json!(sid));
            }
            m.insert("Effect".into(), json!(s(st, "effect").unwrap_or("Allow")));
            for (k, key) in [
                ("actions", "Action"),
                ("not_actions", "NotAction"),
                ("resources", "Resource"),
                ("not_resources", "NotResource"),
            ] {
                let v = list(st, k);
                if !v.is_empty() {
                    m.insert(key.into(), json!(v));
                }
            }
            for (k, key) in [
                ("principals", "Principal"),
                ("not_principals", "NotPrincipal"),
            ] {
                let mut map = serde_json::Map::new();
                for pr in array(st, k) {
                    let Some(ty) = s(pr, "type") else { continue };
                    let mut ids = list(pr, "identifiers");
                    if ids.is_empty() {
                        ids.push(match (ty, &provider_arn) {
                            ("Federated", Some(arn)) => arn.clone(),
                            _ => "(known after apply)".to_string(),
                        });
                    }
                    let e = map.entry(ty.to_string()).or_insert_with(|| json!([]));
                    if let Some(a) = e.as_array_mut() {
                        a.extend(ids.into_iter().map(Value::String));
                    }
                }
                if !map.is_empty() {
                    m.insert(key.into(), Value::Object(map));
                }
            }
            let mut cond = serde_json::Map::new();
            for c in array(st, "condition") {
                let (Some(test), Some(var)) = (s(c, "test"), s(c, "variable")) else {
                    continue;
                };
                let mut values = list(c, "values");
                if values.is_empty() {
                    values.push("(known after apply)".into());
                }
                let op = cond.entry(test.to_string()).or_insert_with(|| json!({}));
                if let Some(o) = op.as_object_mut() {
                    o.insert(var.to_string(), json!(values));
                }
            }
            if !cond.is_empty() {
                m.insert("Condition".into(), Value::Object(cond));
            }
            out.push(Value::Object(m));
        }
        serde_json::from_value(json!({"Version": "2012-10-17", "Statement": out})).ok()
    }

    /// ARN of an OIDC provider referenced from `refs` (managed in the plan or read as a data
    /// source), built from its URL when the ARN itself is not known yet.
    fn oidc_provider_arn(&self, refs: &[String]) -> Option<String> {
        let from_values = |v: &Value| -> Option<String> {
            if let Some(arn) = s(v, "arn") {
                return Some(arn.to_string());
            }
            s(v, "url").map(|u| {
                format!(
                    "arn:aws:iam::(known after apply):oidc-provider/{}",
                    u.trim_start_matches("https://")
                )
            })
        };
        refs.iter().find_map(|r| {
            if r.contains("data.aws_iam_openid_connect_provider.") {
                return self.prior_data.get(r).and_then(from_values);
            }
            if !r.contains("aws_iam_openid_connect_provider.") {
                return None;
            }
            self.planned
                .iter()
                .find(|q| &q.config_addr == r)
                .and_then(|q| from_values(&q.after))
        })
    }

    // -----------------------------------------------------------------------------------------
    // IAM
    // -----------------------------------------------------------------------------------------

    fn principal_names(&self, p: &Planned, attr: &str, ty: &str) -> Vec<String> {
        let mut names: Vec<String> = match p.after.get(attr) {
            Some(Value::String(s)) if !s.is_empty() => vec![s.clone()],
            Some(Value::Array(a)) => a
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect(),
            _ => Vec::new(),
        };
        if names.is_empty() {
            names = self
                .by_config_refs(p, self.config.refs_of(&p.config_addr, attr), &[ty])
                .into_iter()
                .map(|i| self.planned[i].address.clone())
                .collect();
        }
        names
    }

    fn iam(&self, consumed: &mut BTreeSet<usize>) -> Vec<Resource> {
        let mut out = Vec::new();
        // policy planned index -> attached principals
        let mut attached: HashMap<usize, Vec<String>> = HashMap::new();

        const ATTACHMENTS: &[(&str, &[(&str, &str)])] = &[
            (
                "aws_iam_role_policy_attachment",
                &[("role", "aws_iam_role")],
            ),
            (
                "aws_iam_user_policy_attachment",
                &[("user", "aws_iam_user")],
            ),
            (
                "aws_iam_group_policy_attachment",
                &[("group", "aws_iam_group")],
            ),
            (
                "aws_iam_policy_attachment",
                &[
                    ("roles", "aws_iam_role"),
                    ("users", "aws_iam_user"),
                    ("groups", "aws_iam_group"),
                ],
            ),
        ];
        for (i, p) in self.planned.iter().enumerate() {
            let Some((_, principal_attrs)) = ATTACHMENTS.iter().find(|(t, _)| *t == p.type_name)
            else {
                continue;
            };
            let principals: Vec<String> = principal_attrs
                .iter()
                .flat_map(|(attr, ty)| self.principal_names(p, attr, ty))
                .collect();
            let targets = self.targets(p, "policy_arn", &["aws_iam_policy"], &["arn"]);
            if !targets.is_empty() {
                for t in targets {
                    attached.entry(t).or_default().extend(principals.clone());
                }
                continue;
            }
            if let Some(arn) = p
                .str("policy_arn")
                .filter(|a| a.starts_with("arn:aws:iam::aws:policy/"))
            {
                consumed.insert(i);
                let policy = IamPolicy {
                    name: arn.rsplit('/').next().unwrap_or(arn).to_string(),
                    kind: IamPolicyKind::AwsManagedAttachment,
                    arn: Some(arn.to_string()),
                    document: aws_managed_policy_document(arn),
                    attached_to: principals,
                };
                out.push(self.resource(p, policy.name.clone(), Spec::IamPolicy(policy)));
            }
        }

        for (i, p) in self.planned.iter().enumerate() {
            match p.type_name.as_str() {
                "aws_iam_policy" => {
                    consumed.insert(i);
                    let policy = IamPolicy {
                        name: p.str("name").unwrap_or(&p.name).to_string(),
                        kind: IamPolicyKind::CustomerManaged,
                        arn: p.str("arn").map(str::to_string),
                        document: self.policy_attr(p, "policy").known(),
                        attached_to: attached.get(&i).cloned().unwrap_or_default(),
                    };
                    out.push(self.resource(p, policy.name.clone(), Spec::IamPolicy(policy)));
                }
                "aws_iam_role_policy" | "aws_iam_user_policy" | "aws_iam_group_policy" => {
                    consumed.insert(i);
                    let (attr, ty) = match p.type_name.as_str() {
                        "aws_iam_role_policy" => ("role", "aws_iam_role"),
                        "aws_iam_user_policy" => ("user", "aws_iam_user"),
                        _ => ("group", "aws_iam_group"),
                    };
                    let policy = IamPolicy {
                        name: p.str("name").unwrap_or(&p.name).to_string(),
                        kind: IamPolicyKind::Inline,
                        arn: None,
                        document: self.policy_attr(p, "policy").known(),
                        attached_to: self.principal_names(p, attr, ty),
                    };
                    out.push(self.resource(p, policy.name.clone(), Spec::IamPolicy(policy)));
                }
                "aws_iam_role" => {
                    consumed.insert(i);
                    let (trust_policy, trust_policy_unknown) =
                        match self.policy_attr(p, "assume_role_policy") {
                            PolicySource::Known(doc, src) => (Some(Sourced::new(*doc, src)), false),
                            PolicySource::Unknown => (None, true),
                            PolicySource::Absent => (None, false),
                        };
                    let name = p.str("name").unwrap_or(&p.name).to_string();
                    let role = IamRole {
                        name: name.clone(),
                        arn: p.str("arn").map(str::to_string),
                        trust_policy,
                        trust_policy_unknown,
                        previous_trust_policy: p
                            .before
                            .get("assume_role_policy")
                            .and_then(PolicyDocument::from_value),
                        instance_profiles: self
                            .of_type("aws_iam_instance_profile")
                            .filter(|(_, ip)| {
                                self.targets(ip, "role", &["aws_iam_role"], &["name", "id"])
                                    .iter()
                                    .any(|t| self.planned[*t].address == p.address)
                            })
                            .map(|(_, ip)| ip.address.clone())
                            .collect(),
                    };
                    out.push(self.resource(p, name, Spec::IamRole(role)));
                    for ip in array(&p.after, "inline_policy") {
                        let Some(name) = s(ip, "name") else { continue };
                        let policy = IamPolicy {
                            name: name.to_string(),
                            kind: IamPolicyKind::Inline,
                            arn: None,
                            document: ip.get("policy").and_then(PolicyDocument::from_value),
                            attached_to: vec![p.address.clone()],
                        };
                        let mut res = self.resource(p, name.to_string(), Spec::IamPolicy(policy));
                        res.id = format!("{}.inline_policy[\"{name}\"]", p.address);
                        res.type_name = "aws_iam_role.inline_policy".into();
                        res.raw = ip.clone();
                        out.push(res);
                    }
                }
                "aws_iam_user" => {
                    consumed.insert(i);
                    let keys = self
                        .of_type("aws_iam_access_key")
                        .filter(|(_, k)| k.str("status").unwrap_or("Active") == "Active")
                        .filter(|(_, k)| {
                            self.targets(k, "user", &["aws_iam_user"], &["name"])
                                .contains(&i)
                        })
                        .count();
                    let user = IamUser {
                        name: p.str("name").unwrap_or(&p.name).to_string(),
                        active_access_keys: Some(keys),
                        mfa_enabled: None,
                    };
                    out.push(self.resource(p, user.name.clone(), Spec::IamUser(user)));
                }
                _ => {}
            }
        }
        out
    }

    // -----------------------------------------------------------------------------------------
    // CloudTrail / EKS
    // -----------------------------------------------------------------------------------------

    fn logging_and_eks(&self, consumed: &mut BTreeSet<usize>) -> Vec<Resource> {
        let mut out = Vec::new();
        for (i, p) in self.planned.iter().enumerate() {
            match p.type_name.as_str() {
                "aws_cloudtrail" => {
                    consumed.insert(i);
                    let trail = CloudTrail {
                        name: p.str("name").unwrap_or(&p.name).to_string(),
                        multi_region: Some(p.bool("is_multi_region_trail").unwrap_or(false)),
                        logging: Some(p.bool("enable_logging").unwrap_or(true)),
                        log_file_validation: Some(
                            p.bool("enable_log_file_validation").unwrap_or(false),
                        ),
                        kms_key_id: p.str("kms_key_id").map(str::to_string),
                    };
                    out.push(self.resource(p, trail.name.clone(), Spec::CloudTrail(trail)));
                }
                "aws_eks_cluster" => {
                    consumed.insert(i);
                    let vpc = p.block("vpc_config");
                    let cluster = EksCluster {
                        name: p.str("name").unwrap_or(&p.name).to_string(),
                        endpoint_public_access: Some(
                            vpc.and_then(|v| b(v, "endpoint_public_access"))
                                .unwrap_or(true),
                        ),
                        endpoint_private_access: Some(
                            vpc.and_then(|v| b(v, "endpoint_private_access"))
                                .unwrap_or(false),
                        ),
                        public_access_cidrs: vpc
                            .map(|v| strs(v, "public_access_cidrs"))
                            .unwrap_or_default(),
                    };
                    out.push(self.resource(p, cluster.name.clone(), Spec::EksCluster(cluster)));
                }
                _ => {}
            }
        }
        out
    }
}

/// Result of resolving a policy-valued attribute.
enum PolicySource {
    Known(Box<PolicyDocument>, String),
    /// Only known after apply and not reconstructable.
    Unknown,
    Absent,
}

impl PolicySource {
    fn known(self) -> Option<PolicyDocument> {
        match self {
            PolicySource::Known(d, _) => Some(*d),
            _ => None,
        }
    }
}

/// Data sources already read at plan time, from `prior_state.values.root_module`.
fn collect_prior_data(module: &Value, out: &mut HashMap<String, Value>) {
    for r in array(module, "resources") {
        if s(r, "mode") == Some("data") {
            if let Some(addr) = s(r, "address") {
                let (cfg, _) = strip_indexes(addr);
                out.entry(cfg)
                    .or_insert_with(|| r.get("values").cloned().unwrap_or(Value::Null));
            }
        }
    }
    for c in array(module, "child_modules") {
        collect_prior_data(c, out);
    }
}

/// Configuration expressions -> plain values (`constant_value`); references become null.
fn config_values(expr: &Value) -> Value {
    match expr {
        Value::Object(m) if m.contains_key("constant_value") => m["constant_value"].clone(),
        Value::Object(m) if m.contains_key("references") => Value::Null,
        Value::Object(m) => Value::Object(
            m.iter()
                .map(|(k, v)| (k.clone(), config_values(v)))
                .collect(),
        ),
        Value::Array(a) => Value::Array(a.iter().map(config_values).collect()),
        other => other.clone(),
    }
}

fn string_map(v: Option<&Value>) -> BTreeMap<String, String> {
    v.and_then(Value::as_object)
        .map(|m| {
            m.iter()
                .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_string())))
                .collect()
        })
        .unwrap_or_default()
}

fn dedup(v: &mut Vec<String>) {
    let mut seen = BTreeSet::new();
    v.retain(|x| seen.insert(x.clone()));
}

/// Decoded user data. `aws_instance.user_data` is stored as a SHA-1 hash in plans (skipped);
/// `user_data_base64` and launch template `user_data` are base64.
fn user_data(p: &Planned) -> Option<Sourced<String>> {
    let is_hash = |v: &str| v.len() == 40 && v.chars().all(|c| c.is_ascii_hexdigit());
    let base64 = if p.type_name == "aws_launch_template" {
        p.str("user_data")
    } else {
        p.str("user_data_base64")
    };
    if let Some(text) = base64.and_then(crate::util::base64_decode) {
        let attr = if p.type_name == "aws_launch_template" {
            "user_data"
        } else {
            "user_data_base64"
        };
        return Some(Sourced::new(text, format!("{}.{attr}", p.address)));
    }
    p.str("user_data")
        .filter(|v| !is_hash(v) && p.type_name == "aws_instance")
        .map(|v| Sourced::new(v.to_string(), format!("{}.user_data", p.address)))
}

/// True when the `after_unknown` value at `pointer` is `true` or a list containing `true`.
fn unknown_at(unknown: &Value, pointer: &str) -> bool {
    match unknown.pointer(pointer) {
        Some(Value::Bool(true)) => true,
        Some(Value::Array(a)) => a.iter().any(|v| v == &Value::Bool(true)),
        _ => false,
    }
}

fn prefix_ref(p: &Planned, id: &str) -> PrefixListRef {
    PrefixListRef {
        id: id.to_string(),
        entries: Some(
            array(&p.after, "entry")
                .iter()
                .filter_map(|e| s(e, "cidr").map(str::to_string))
                .collect(),
        ),
    }
}

fn apply_companion(p: &Planned, res: &mut Resource, bucket: &mut S3Bucket) {
    match p.type_name.as_str() {
        "aws_s3_bucket_policy" => {
            if p.is_unknown("policy") {
                res.unknown.insert("policy".into());
            } else if let Some(doc) = p.after.get("policy").and_then(PolicyDocument::from_value) {
                bucket.policy = Some(Sourced::new(doc, &p.address));
            }
        }
        "aws_s3_bucket_acl" => {
            let grants: Vec<AclGrant> = p
                .block("access_control_policy")
                .map(|acp| array(acp, "grant"))
                .unwrap_or(&[])
                .iter()
                .map(|g| {
                    let grantee = first(g, "grantee");
                    AclGrant {
                        grantee_type: grantee.and_then(|g| s(g, "type")).unwrap_or("").to_string(),
                        uri: grantee.and_then(|g| s(g, "uri")).map(str::to_string),
                        permission: s(g, "permission").unwrap_or("").to_string(),
                    }
                })
                .collect();
            bucket.acl = Some(Sourced::new(
                BucketAcl {
                    canned: p.str("acl").map(str::to_string),
                    grants,
                },
                &p.address,
            ));
        }
        "aws_s3_bucket_public_access_block" => {
            bucket.public_access_block = Some(Sourced::new(pab_from(&p.after), &p.address));
        }
        "aws_s3_bucket_server_side_encryption_configuration" => {
            if let Some(enc) = sse_from_rules(array(&p.after, "rule")) {
                bucket.encryption = Some(Sourced::new(enc, &p.address));
            }
        }
        "aws_s3_bucket_ownership_controls" => {
            bucket.object_ownership = p
                .block("rule")
                .and_then(|r| s(r, "object_ownership"))
                .map(str::to_string);
        }
        "aws_s3_object" | "aws_s3_bucket_object" => {
            if matches!(
                p.str("acl"),
                Some("public-read" | "public-read-write" | "authenticated-read")
            ) {
                let key = p.str("key").unwrap_or(&p.name);
                bucket.public_objects.push(Sourced::new(
                    format!("{key} (acl={})", p.str("acl").unwrap_or("")),
                    &p.address,
                ));
            }
        }
        _ => {}
    }
}

fn pab_from(v: &Value) -> PublicAccessBlock {
    PublicAccessBlock {
        block_public_acls: b(v, "block_public_acls").unwrap_or(false),
        ignore_public_acls: b(v, "ignore_public_acls").unwrap_or(false),
        block_public_policy: b(v, "block_public_policy").unwrap_or(false),
        restrict_public_buckets: b(v, "restrict_public_buckets").unwrap_or(false),
    }
}

fn sse_from_rules(rules: &[Value]) -> Option<BucketEncryption> {
    rules.iter().find_map(|r| {
        let d = first(r, "apply_server_side_encryption_by_default")?;
        Some(BucketEncryption {
            algorithm: s(d, "sse_algorithm")?.to_string(),
            kms_key_id: s(d, "kms_master_key_id").map(str::to_string),
        })
    })
}

fn unknown_keys(v: &Value) -> BTreeSet<String> {
    v.as_object()
        .map(|m| {
            m.iter()
                .filter(|(_, v)| **v == Value::Bool(true))
                .map(|(k, _)| k.clone())
                .collect()
        })
        .unwrap_or_default()
}

pub(crate) fn default_db_port(engine: Option<&str>) -> Option<u16> {
    let e = engine?.to_ascii_lowercase();
    Some(if e.contains("postgres") {
        5432
    } else if e.contains("mysql") || e.contains("mariadb") {
        3306
    } else if e.starts_with("sqlserver") {
        1433
    } else if e.starts_with("oracle") {
        1521
    } else if e.starts_with("db2") {
        50000
    } else {
        return None;
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_instance_keys() {
        assert_eq!(
            strip_indexes(r#"module.net["eu.west"].aws_security_group.web[0]"#),
            (
                "module.net.aws_security_group.web".to_string(),
                Some("0".to_string())
            )
        );
        assert_eq!(
            strip_indexes("aws_s3_bucket.b"),
            ("aws_s3_bucket.b".to_string(), None)
        );
    }

    #[test]
    fn normalises_references() {
        assert_eq!(
            normalize_ref("aws_s3_bucket.b.id", ""),
            Some("aws_s3_bucket.b".into())
        );
        assert_eq!(
            normalize_ref("aws_s3_bucket.b[0].id", "module.m."),
            Some("module.m.aws_s3_bucket.b".into())
        );
        assert_eq!(
            normalize_ref("data.aws_iam_policy_document.p.json", ""),
            Some("data.aws_iam_policy_document.p".into())
        );
        assert_eq!(normalize_ref("var.bucket_name", ""), None);
    }

    fn rc(address: &str, ty: &str, after: Value, unknown: Value) -> Value {
        json!({"address": address, "mode": "managed", "type": ty, "name": "x",
               "change": {"actions": ["create"], "after": after, "after_unknown": unknown}})
    }

    fn cfg(address: &str, refs: &[(&str, &[&str])]) -> Value {
        let exprs: serde_json::Map<String, Value> = refs
            .iter()
            .map(|(attr, r)| (attr.to_string(), json!({ "references": r })))
            .collect();
        json!({"address": address, "expressions": exprs})
    }

    fn by_id<'a>(res: &'a [Resource], id: &str) -> &'a Resource {
        res.iter()
            .find(|r| r.id == id)
            .unwrap_or_else(|| panic!("no {id}"))
    }

    #[test]
    fn joins_companions_by_reference_and_pairs_count_instances() {
        let plan = json!({
            "resource_changes": [
                rc("aws_s3_bucket.b[0]", "aws_s3_bucket", json!({"bucket": "logs-0"}), json!({"id": true})),
                rc("aws_s3_bucket.b[1]", "aws_s3_bucket", json!({"bucket": "logs-1"}), json!({"id": true})),
                rc("aws_s3_bucket_public_access_block.b[0]", "aws_s3_bucket_public_access_block",
                   json!({"block_public_acls": true, "ignore_public_acls": true, "block_public_policy": true, "restrict_public_buckets": true}),
                   json!({"bucket": true})),
                rc("aws_s3_bucket_public_access_block.b[1]", "aws_s3_bucket_public_access_block",
                   json!({"block_public_acls": false}), json!({"bucket": true})),
            ],
            "configuration": {"root_module": {"resources": [
                cfg("aws_s3_bucket_public_access_block.b", &[("bucket", &["aws_s3_bucket.b[count.index].id", "aws_s3_bucket.b"])]),
            ]}}
        });
        let res = load(&plan.to_string(), "plan.json").unwrap();
        let pab = |id: &str| match &by_id(&res, id).spec {
            Spec::S3Bucket(b) => b.public_access_block.clone().unwrap(),
            _ => panic!(),
        };
        assert!(pab("aws_s3_bucket.b[0]").value.is_fully_enabled());
        assert_eq!(
            pab("aws_s3_bucket.b[1]").source,
            "aws_s3_bucket_public_access_block.b[1]"
        );
        assert!(!pab("aws_s3_bucket.b[1]").value.block_public_acls);
    }

    #[test]
    fn new_buckets_get_aws_defaults_and_external_buckets_are_synthesised() {
        let plan = json!({"resource_changes": [
            rc("aws_s3_bucket.fresh", "aws_s3_bucket", json!({"bucket": "fresh"}), json!({})),
            rc("aws_s3_bucket_policy.legacy", "aws_s3_bucket_policy",
               json!({"bucket": "legacy-bucket", "policy": r#"{"Statement":[{"Effect":"Allow","Principal":"*","Action":"s3:GetObject","Resource":"*"}]}"#}),
               json!({})),
        ]});
        let res = load(&plan.to_string(), "plan.json").unwrap();
        let Spec::S3Bucket(fresh) = &by_id(&res, "aws_s3_bucket.fresh").spec else {
            panic!()
        };
        assert!(fresh.effective_public_access_block().is_fully_enabled());
        assert!(fresh.acls_disabled());
        let legacy = by_id(&res, "s3://legacy-bucket");
        let Spec::S3Bucket(b) = &legacy.spec else {
            panic!()
        };
        assert!(b.policy.is_some());
        assert!(
            b.public_access_block.is_none(),
            "no defaults for buckets managed elsewhere"
        );
    }

    #[test]
    fn aws_managed_admin_attachment_is_modelled() {
        let plan = json!({"resource_changes": [
            rc("aws_iam_role_policy_attachment.ops", "aws_iam_role_policy_attachment",
               json!({"role": "ops", "policy_arn": "arn:aws:iam::aws:policy/AdministratorAccess"}), json!({})),
        ]});
        let res = load(&plan.to_string(), "plan.json").unwrap();
        let Spec::IamPolicy(p) = &by_id(&res, "aws_iam_role_policy_attachment.ops").spec else {
            panic!()
        };
        assert_eq!(p.kind, IamPolicyKind::AwsManagedAttachment);
        assert_eq!(p.attached_to, ["ops"]);
        assert!(
            p.document
                .as_ref()
                .unwrap()
                .statements()
                .any(|s| s.is_full_admin())
        );
    }

    #[test]
    fn deleted_and_data_resources_are_ignored() {
        let mut deleted = rc("aws_s3_bucket.old", "aws_s3_bucket", Value::Null, json!({}));
        deleted["change"]["actions"] = json!(["delete"]);
        let mut data = rc(
            "data.aws_caller_identity.me",
            "aws_caller_identity",
            json!({}),
            json!({}),
        );
        data["mode"] = json!("data");
        let plan = json!({"resource_changes": [deleted, data]});
        assert!(load(&plan.to_string(), "plan.json").unwrap().is_empty());
    }

    #[test]
    fn deferred_policy_document_is_reconstructed_from_configuration() {
        let mut ds = rc(
            "data.aws_iam_policy_document.trust",
            "aws_iam_policy_document",
            json!({"statement": [{"effect": "Allow", "actions": ["sts:AssumeRoleWithWebIdentity"],
                                  "principals": [{"type": "Federated"}],
                                  "condition": [{"test": "StringEquals",
                                                 "variable": "token.actions.githubusercontent.com:aud",
                                                 "values": ["sts.amazonaws.com"]}]}]}),
            json!({"json": true, "statement": [{"principals": [{"identifiers": true}]}]}),
        );
        ds["mode"] = json!("data");
        ds["change"]["actions"] = json!(["read"]);
        let plan = json!({
            "resource_changes": [
                ds,
                rc("aws_iam_role.ci", "aws_iam_role", json!({"name": "ci"}),
                   json!({"assume_role_policy": true})),
            ],
            "configuration": {"root_module": {"resources": [
                cfg("aws_iam_role.ci", &[("assume_role_policy",
                    &["data.aws_iam_policy_document.trust.json", "data.aws_iam_policy_document.trust"])]),
                {"address": "data.aws_iam_policy_document.trust", "mode": "data", "expressions": {
                    "statement": [{"principals": [{"type": {"constant_value": "Federated"},
                        "identifiers": {"references": ["aws_iam_openid_connect_provider.github.arn"]}}]}]}},
            ]}}
        });
        let res = load(&plan.to_string(), "plan.json").unwrap();
        let Spec::IamRole(role) = &by_id(&res, "aws_iam_role.ci").spec else {
            panic!()
        };
        assert!(!role.trust_policy_unknown);
        let trust = role.trust_policy.as_ref().unwrap();
        assert!(trust.source.contains("data.aws_iam_policy_document.trust"));
        let st = trust.value.statements().next().unwrap();
        assert!(st.allows_action("sts:AssumeRoleWithWebIdentity"));
        assert_eq!(st.conditions().len(), 1);
    }

    #[test]
    fn subnet_routing_follows_route_table_references() {
        let plan = json!({
            "resource_changes": [
                rc("aws_subnet.pub", "aws_subnet", json!({"cidr_block": "10.0.0.0/24"}), json!({"id": true})),
                rc("aws_subnet.priv", "aws_subnet", json!({"cidr_block": "10.0.1.0/24"}), json!({"id": true})),
                rc("aws_internet_gateway.gw", "aws_internet_gateway", json!({}), json!({"id": true})),
                rc("aws_nat_gateway.nat", "aws_nat_gateway", json!({}), json!({"id": true})),
                rc("aws_route_table.pub", "aws_route_table", json!({}), json!({"id": true, "route": true})),
                rc("aws_route_table.priv", "aws_route_table", json!({}), json!({"id": true, "route": true})),
                rc("aws_route.pub", "aws_route", json!({"destination_cidr_block": "0.0.0.0/0"}), json!({"gateway_id": true})),
                rc("aws_route.priv", "aws_route", json!({"destination_cidr_block": "0.0.0.0/0"}), json!({"nat_gateway_id": true})),
                rc("aws_route_table_association.pub", "aws_route_table_association", json!({}), json!({"subnet_id": true})),
                rc("aws_route_table_association.priv", "aws_route_table_association", json!({}), json!({"subnet_id": true})),
            ],
            "configuration": {"root_module": {"resources": [
                cfg("aws_route.pub", &[("route_table_id", &["aws_route_table.pub.id"]), ("gateway_id", &["aws_internet_gateway.gw.id"])]),
                cfg("aws_route.priv", &[("route_table_id", &["aws_route_table.priv.id"]), ("nat_gateway_id", &["aws_nat_gateway.nat.id"])]),
                cfg("aws_route_table_association.pub", &[("subnet_id", &["aws_subnet.pub.id"]), ("route_table_id", &["aws_route_table.pub.id"])]),
                cfg("aws_route_table_association.priv", &[("subnet_id", &["aws_subnet.priv.id"]), ("route_table_id", &["aws_route_table.priv.id"])]),
            ]}}
        });
        let res = load(&plan.to_string(), "plan.json").unwrap();
        let routing = |id: &str| match &by_id(&res, id).spec {
            Spec::Subnet(s) => s.routing.clone(),
            _ => panic!(),
        };
        assert!(matches!(
            routing("aws_subnet.pub"),
            SubnetRouting::Public(_)
        ));
        assert!(matches!(
            routing("aws_subnet.priv"),
            SubnetRouting::Private(_)
        ));
    }

    #[test]
    fn default_ports() {
        assert_eq!(default_db_port(Some("aurora-postgresql")), Some(5432));
        assert_eq!(default_db_port(Some("mysql")), Some(3306));
        assert_eq!(default_db_port(Some("redis")), None);
    }
}

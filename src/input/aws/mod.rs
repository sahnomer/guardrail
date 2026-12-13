//! Live AWS posture.
//!
//! [`AwsPosture`] is the seam between guardrail and AWS: one method per read-only API call
//! guardrail needs, returning the real response shapes from [`types`]. [`collect`] turns those
//! responses into the common resource model.
//!
//! guardrail ships [`FixturePosture`] (reads an `aws.json` snapshot). A live implementation wraps
//! the AWS SDK clients (`aws-sdk-s3`, `aws-sdk-ec2`, ...) and maps each SDK output onto the same
//! types; nothing else changes. Required IAM permissions are the read-only actions named after
//! each method (all covered by the AWS-managed `SecurityAudit` policy).

mod fixture;
pub mod types;

use std::collections::HashMap;

pub use fixture::FixturePosture;
use types::*;

use crate::model::{self, *};
use crate::policy_doc::PolicyDocument;

#[derive(Debug, thiserror::Error)]
pub enum PostureError {
    /// The operation was not captured (fixture) or not permitted to run (scoped scan).
    #[error("{operation}: not captured")]
    NotCaptured { operation: String },
    #[error("{operation}: {code}: {message}")]
    Api {
        operation: String,
        code: String,
        message: String,
    },
    #[error("{operation}: malformed response: {source}")]
    Decode {
        operation: String,
        #[source]
        source: serde_json::Error,
    },
}

pub type PostureResult<T> = Result<T, PostureError>;

/// Read-only view of an AWS account/region. `Ok(None)` means "the configuration does not exist"
/// (e.g. `NoSuchBucketPolicy`), which is itself evidence.
pub trait AwsPosture {
    fn region(&self) -> String;
    /// `sts:GetCallerIdentity`
    fn caller_identity(&self) -> PostureResult<Option<CallerIdentity>>;
    /// `s3control:GetPublicAccessBlock` (account level)
    fn s3_account_public_access_block(
        &self,
    ) -> PostureResult<Option<PublicAccessBlockConfiguration>>;
    /// `s3:ListBuckets`
    fn s3_list_buckets(&self) -> PostureResult<Vec<Bucket>>;
    /// `s3:GetBucketPolicy` (policy JSON string)
    fn s3_bucket_policy(&self, bucket: &str) -> PostureResult<Option<String>>;
    /// `s3:GetPublicAccessBlock`
    fn s3_bucket_public_access_block(
        &self,
        bucket: &str,
    ) -> PostureResult<Option<PublicAccessBlockConfiguration>>;
    /// `s3:GetBucketAcl`
    fn s3_bucket_acl(&self, bucket: &str) -> PostureResult<Option<GetBucketAclOutput>>;
    /// `s3:GetBucketOwnershipControls` (`ObjectOwnership` of the first rule)
    fn s3_bucket_ownership_controls(&self, bucket: &str) -> PostureResult<Option<String>>;
    /// `s3:GetBucketEncryption`
    fn s3_bucket_encryption(
        &self,
        bucket: &str,
    ) -> PostureResult<Option<ServerSideEncryptionByDefault>>;
    /// `ec2:DescribeSecurityGroups`
    fn ec2_security_groups(&self) -> PostureResult<Vec<types::SecurityGroup>>;
    /// `ec2:GetManagedPrefixListEntries`
    fn ec2_prefix_list_entries(&self, id: &str) -> PostureResult<Option<Vec<PrefixListEntry>>>;
    /// `ec2:DescribeInstances`
    fn ec2_instances(&self) -> PostureResult<Vec<Instance>>;
    /// `ec2:DescribeSubnets`
    fn ec2_subnets(&self) -> PostureResult<Vec<types::Subnet>>;
    /// `ec2:DescribeRouteTables`
    fn ec2_route_tables(&self) -> PostureResult<Vec<RouteTable>>;
    /// `elasticloadbalancing:DescribeLoadBalancers`
    fn elbv2_load_balancers(&self) -> PostureResult<Vec<types::LoadBalancer>>;
    /// `elasticloadbalancing:DescribeTargetGroups`
    fn elbv2_target_groups(&self) -> PostureResult<Vec<types::TargetGroup>>;
    /// `elasticloadbalancing:DescribeTargetHealth` (registered target ids)
    fn elbv2_target_health(&self, target_group_arn: &str) -> PostureResult<Vec<String>>;
    /// `ec2:GetEbsEncryptionByDefault`
    fn ec2_ebs_encryption_by_default(&self) -> PostureResult<Option<bool>>;
    /// `ec2:DescribeVolumes`
    fn ec2_volumes(&self) -> PostureResult<Vec<Volume>>;
    /// `rds:DescribeDBInstances`
    fn rds_db_instances(&self) -> PostureResult<Vec<DbInstance>>;
    /// `iam:GetAccountAuthorizationDetails`
    fn iam_account_authorization_details(&self) -> PostureResult<AccountAuthorizationDetails>;
    /// `iam:ListAccessKeys`
    fn iam_access_keys(&self, user: &str) -> PostureResult<Option<Vec<AccessKeyMetadata>>>;
    /// `iam:ListMFADevices`
    fn iam_mfa_devices(&self, user: &str) -> PostureResult<Option<Vec<MfaDevice>>>;
    /// `cloudtrail:DescribeTrails`
    fn cloudtrail_trails(&self) -> PostureResult<Vec<Trail>>;
    /// `cloudtrail:GetTrailStatus`
    fn cloudtrail_trail_status(&self, name: &str) -> PostureResult<Option<GetTrailStatusOutput>>;
    /// `eks:ListClusters` + `eks:DescribeCluster`
    fn eks_clusters(&self) -> PostureResult<Vec<EksClusterDescription>>;
}

/// Is `key` an `aws.json` operation key such as `s3:GetBucketPolicy`?
pub fn is_operation_key(key: &str) -> bool {
    const SERVICES: &[&str] = &[
        "sts",
        "s3",
        "s3control",
        "ec2",
        "rds",
        "iam",
        "cloudtrail",
        "eks",
        "elbv2",
        "elasticloadbalancing",
    ];
    key.split_once(':')
        .is_some_and(|(svc, op)| SERVICES.contains(&svc) && op.starts_with(char::is_uppercase))
}

#[derive(Debug, Default)]
pub struct Collected {
    pub resources: Vec<Resource>,
    /// Partial-collection problems (e.g. `AccessDenied` on one bucket). The scan continues.
    pub warnings: Vec<String>,
}

struct Ctx<'a> {
    file: &'a str,
    account: String,
    region: String,
    warnings: Vec<String>,
}

impl Ctx<'_> {
    /// Unwrap a call result, downgrading errors to warnings.
    fn ok<T>(&mut self, r: PostureResult<T>) -> Option<T> {
        match r {
            Ok(v) => Some(v),
            Err(PostureError::NotCaptured { .. }) => None,
            Err(e) => {
                self.warnings.push(format!("aws posture: {e}"));
                None
            }
        }
    }

    fn resource(
        &self,
        id: String,
        type_name: &str,
        name: &str,
        spec: Spec,
        raw: serde_json::Value,
    ) -> Resource {
        Resource {
            id,
            type_name: type_name.to_string(),
            name: name.to_string(),
            origin: Origin::AwsLive {
                account_id: self.account.clone(),
                region: self.region.clone(),
            },
            location: Location {
                file: self.file.to_string(),
                line: None,
            },
            spec,
            unknown: Default::default(),
            raw,
        }
    }

    fn arn(&self, service: &str, resource: &str) -> String {
        format!(
            "arn:aws:{service}:{}:{}:{resource}",
            self.region, self.account
        )
    }
}

fn pab(c: PublicAccessBlockConfiguration) -> model::PublicAccessBlock {
    model::PublicAccessBlock {
        block_public_acls: c.block_public_acls,
        ignore_public_acls: c.ignore_public_acls,
        block_public_policy: c.block_public_policy,
        restrict_public_buckets: c.restrict_public_buckets,
    }
}

/// Collect posture through `posture` into normalised resources.
pub fn collect(posture: &dyn AwsPosture, file: &str) -> anyhow::Result<Collected> {
    let mut ctx = Ctx {
        file,
        account: String::new(),
        region: posture.region(),
        warnings: Vec::new(),
    };
    ctx.account = ctx
        .ok(posture.caller_identity())
        .flatten()
        .map(|i| i.account)
        .unwrap_or_else(|| "000000000000".into());

    let mut out = Vec::new();

    // Account-level settings. "Captured and not configured" (NoSuchPublicAccessBlockConfiguration)
    // is modelled as an all-false block; "not captured" stays `None` so rules do not guess.
    let account_pab = ctx
        .ok(posture.s3_account_public_access_block())
        .map(|o| match o {
            Some(c) => Sourced::new(pab(c), "s3control:GetPublicAccessBlock"),
            None => Sourced::new(
                model::PublicAccessBlock::default(),
                "s3control:GetPublicAccessBlock (NoSuchPublicAccessBlockConfiguration)",
            ),
        });
    let ebs_default = ctx.ok(posture.ec2_ebs_encryption_by_default()).flatten();
    let trails = ctx.ok(posture.cloudtrail_trails());
    let account = ctx.account.clone();
    out.push(ctx.resource(
        format!("arn:aws:iam::{account}:root"),
        "aws:account",
        &account,
        Spec::AwsAccount(AwsAccount {
            account_id: Some(account.clone()),
            s3_public_access_block: account_pab.clone(),
            ebs_encryption_by_default: ebs_default,
            trail_count: trails.as_ref().map(Vec::len),
        }),
        serde_json::json!({ "AccountId": account }),
    ));

    // S3
    let buckets = ctx.ok(posture.s3_list_buckets()).unwrap_or_default();
    for b in buckets {
        let name = b.name.as_str();
        let mut bucket = S3Bucket {
            name: name.to_string(),
            account_public_access_block: account_pab.clone(),
            ..Default::default()
        };
        if let Some(Some(policy)) = ctx.ok(posture.s3_bucket_policy(name)) {
            match PolicyDocument::parse(&policy) {
                Ok(doc) => bucket.policy = Some(Sourced::new(doc, "s3:GetBucketPolicy")),
                Err(e) => ctx
                    .warnings
                    .push(format!("bucket {name}: unparseable policy: {e}")),
            }
        }
        if let Some(p) = ctx.ok(posture.s3_bucket_public_access_block(name)) {
            bucket.public_access_block = p.map(|p| Sourced::new(pab(p), "s3:GetPublicAccessBlock"));
        }
        if let Some(Some(acl)) = ctx.ok(posture.s3_bucket_acl(name)) {
            bucket.acl = Some(Sourced::new(
                BucketAcl {
                    canned: None,
                    grants: acl
                        .grants
                        .into_iter()
                        .map(|g| AclGrant {
                            grantee_type: g.grantee.kind,
                            uri: g.grantee.uri,
                            permission: g.permission,
                        })
                        .collect(),
                },
                "s3:GetBucketAcl",
            ));
        }
        bucket.object_ownership = ctx.ok(posture.s3_bucket_ownership_controls(name)).flatten();
        if let Some(Some(enc)) = ctx.ok(posture.s3_bucket_encryption(name)) {
            bucket.encryption = Some(Sourced::new(
                BucketEncryption {
                    algorithm: enc.sse_algorithm,
                    kms_key_id: enc.kms_master_key_id,
                },
                "s3:GetBucketEncryption",
            ));
        }
        let raw = serde_json::json!({ "Name": name, "BucketRegion": b.bucket_region });
        out.push(ctx.resource(
            format!("arn:aws:s3:::{name}"),
            "aws:s3:bucket",
            name,
            Spec::S3Bucket(bucket),
            raw,
        ));
    }

    // Security groups (needed again for RDS reachability).
    let mut sg_ingress: HashMap<String, Vec<IngressRule>> = HashMap::new();
    let sgs = ctx.ok(posture.ec2_security_groups()).unwrap_or_default();
    for sg in sgs {
        let mut ingress = Vec::new();
        for (n, perm) in sg.ip_permissions.iter().enumerate() {
            let prefix_lists = perm
                .prefix_list_ids
                .iter()
                .map(|pl| PrefixListRef {
                    id: pl.prefix_list_id.clone(),
                    entries: ctx
                        .ok(posture.ec2_prefix_list_entries(&pl.prefix_list_id))
                        .flatten()
                        .map(|e| e.into_iter().map(|e| e.cidr).collect()),
                })
                .collect();
            ingress.push(IngressRule {
                protocol: perm.ip_protocol.clone(),
                from_port: perm.from_port.and_then(|p| u16::try_from(p).ok()),
                to_port: perm.to_port.and_then(|p| u16::try_from(p).ok()),
                cidrs: perm
                    .ip_ranges
                    .iter()
                    .map(|r| r.cidr_ip.clone())
                    .chain(perm.ipv6_ranges.iter().map(|r| r.cidr_ipv6.clone()))
                    .collect(),
                prefix_lists,
                source_security_groups: perm
                    .user_id_group_pairs
                    .iter()
                    .filter_map(|p| p.group_id.clone())
                    .collect(),
                description: perm.ip_ranges.iter().find_map(|r| r.description.clone()),
                source: format!("{}.IpPermissions[{n}]", sg.group_id),
            });
        }
        sg_ingress.insert(sg.group_id.clone(), ingress.clone());
        let spec = Spec::SecurityGroup(model::SecurityGroup {
            group_id: Some(sg.group_id.clone()),
            name: sg.group_name.clone(),
            vpc_id: sg.vpc_id.clone(),
            ingress,
        });
        let raw = serde_json::json!({ "GroupId": sg.group_id, "GroupName": sg.group_name, "VpcId": sg.vpc_id });
        out.push(ctx.resource(
            ctx.arn("ec2", &format!("security-group/{}", sg.group_id)),
            "aws:ec2:security-group",
            &sg.group_name,
            spec,
            raw,
        ));
    }

    // IAM details are needed early: instance profiles map instances to roles.
    let iam_details = ctx.ok(posture.iam_account_authorization_details());
    let profile_roles: HashMap<String, String> = iam_details
        .iter()
        .flat_map(|d| &d.role_detail_list)
        .flat_map(|r| {
            let role = r
                .arn
                .clone()
                .unwrap_or_else(|| format!("arn:aws:iam::{}:role/{}", ctx.account, r.role_name));
            r.instance_profile_list
                .iter()
                .filter_map(move |p| p.arn.clone().map(|a| (a, role.clone())))
        })
        .collect();

    // Subnets and routing.
    let tables = ctx.ok(posture.ec2_route_tables()).unwrap_or_default();
    for sn in ctx.ok(posture.ec2_subnets()).unwrap_or_default() {
        let explicit = tables.iter().find(|t| {
            t.associations
                .iter()
                .any(|a| a.subnet_id.as_deref() == Some(&sn.subnet_id))
        });
        let main = tables
            .iter()
            .find(|t| t.vpc_id == sn.vpc_id && t.associations.iter().any(|a| a.main));
        let routing = match explicit.or(main) {
            Some(t) => route_table_routing(t),
            None => SubnetRouting::Unknown,
        };
        let tags: std::collections::BTreeMap<String, String> = sn
            .tags
            .iter()
            .map(|t| (t.key.clone(), t.value.clone()))
            .collect();
        let name = tags
            .get("Name")
            .cloned()
            .unwrap_or_else(|| sn.subnet_id.clone());
        out.push(ctx.resource(
            ctx.arn("ec2", &format!("subnet/{}", sn.subnet_id)),
            "aws:ec2:subnet",
            &name,
            Spec::Subnet(model::Subnet {
                subnet_id: Some(sn.subnet_id.clone()),
                vpc_id: sn.vpc_id.clone(),
                cidr: sn.cidr_block.clone(),
                map_public_ip_on_launch: sn.map_public_ip_on_launch,
                routing,
                tags,
            }),
            serde_json::json!({ "SubnetId": sn.subnet_id }),
        ));
    }

    // Load balancers and target groups.
    for lb in ctx.ok(posture.elbv2_load_balancers()).unwrap_or_default() {
        let name = lb
            .load_balancer_name
            .clone()
            .unwrap_or_else(|| lb.load_balancer_arn.clone());
        out.push(
            ctx.resource(
                lb.load_balancer_arn.clone(),
                "aws:elasticloadbalancing:loadbalancer",
                &name,
                Spec::LoadBalancer(model::LoadBalancer {
                    name: name.clone(),
                    arn: Some(lb.load_balancer_arn.clone()),
                    kind: lb.kind.clone().unwrap_or_else(|| "application".into()),
                    internet_facing: lb.scheme.as_deref().map(|s| s == "internet-facing"),
                    security_groups: lb.security_groups.clone(),
                    subnets: lb
                        .availability_zones
                        .iter()
                        .filter_map(|z| z.subnet_id.clone())
                        .collect(),
                    target_groups: Vec::new(),
                    instances: Vec::new(),
                }),
                serde_json::json!({ "LoadBalancerArn": lb.load_balancer_arn, "Scheme": lb.scheme }),
            ),
        );
    }
    for tg in ctx.ok(posture.elbv2_target_groups()).unwrap_or_default() {
        let targets = ctx
            .ok(posture.elbv2_target_health(&tg.target_group_arn))
            .unwrap_or_default();
        let name = tg
            .target_group_name
            .clone()
            .unwrap_or_else(|| tg.target_group_arn.clone());
        out.push(ctx.resource(
            tg.target_group_arn.clone(),
            "aws:elasticloadbalancing:targetgroup",
            &name,
            Spec::TargetGroup(model::TargetGroup {
                name: name.clone(),
                arn: Some(tg.target_group_arn.clone()),
                targets,
                load_balancers: tg.load_balancer_arns.clone(),
            }),
            serde_json::json!({ "TargetGroupArn": tg.target_group_arn }),
        ));
    }

    // EC2 instances & volumes
    for inst in ctx.ok(posture.ec2_instances()).unwrap_or_default() {
        let name = inst
            .tags
            .iter()
            .find(|t| t.key == "Name")
            .map(|t| t.value.clone())
            .unwrap_or_else(|| inst.instance_id.clone());
        let md = inst.metadata_options.as_ref();
        let profile = inst
            .iam_instance_profile
            .as_ref()
            .and_then(|p| p.arn.clone());
        let spec = Spec::Ec2Instance(Ec2Instance {
            instance_id: Some(inst.instance_id.clone()),
            http_tokens: md.and_then(|m| m.http_tokens.clone()),
            http_endpoint: md.and_then(|m| m.http_endpoint.clone()),
            is_launch_template: false,
            root_volume_encrypted: None,
            security_groups: inst
                .security_groups
                .iter()
                .filter_map(|g| g.group_id.clone())
                .collect(),
            subnets: inst.subnet_id.clone().into_iter().collect(),
            associate_public_ip: None,
            public_ip: inst
                .public_ip_address
                .clone()
                .map(|ip| Sourced::new(ip, "ec2:DescribeInstances PublicIpAddress")),
            role: profile.as_ref().and_then(|p| profile_roles.get(p).cloned()),
            instance_profile: profile,
            launch_template: None,
            user_data: None,
            tags: inst
                .tags
                .iter()
                .map(|t| (t.key.clone(), t.value.clone()))
                .collect(),
        });
        out.push(ctx.resource(
            ctx.arn("ec2", &format!("instance/{}", inst.instance_id)),
            "aws:ec2:instance",
            &name,
            spec,
            serde_json::json!({ "InstanceId": inst.instance_id }),
        ));
    }
    for vol in ctx.ok(posture.ec2_volumes()).unwrap_or_default() {
        let spec = Spec::EbsVolume(EbsVolume {
            volume_id: Some(vol.volume_id.clone()),
            encrypted: Some(vol.encrypted),
            account_default_encryption: ebs_default,
        });
        out.push(ctx.resource(
            ctx.arn("ec2", &format!("volume/{}", vol.volume_id)),
            "aws:ec2:volume",
            &vol.volume_id,
            spec,
            serde_json::json!({ "VolumeId": vol.volume_id, "Encrypted": vol.encrypted }),
        ));
    }

    // RDS
    for db in ctx.ok(posture.rds_db_instances()).unwrap_or_default() {
        let spec = Spec::RdsInstance(RdsInstance {
            identifier: db.db_instance_identifier.clone(),
            port: db
                .endpoint
                .as_ref()
                .and_then(|e| e.port)
                .or_else(|| crate::input::terraform::default_db_port(db.engine.as_deref())),
            engine: db.engine.clone(),
            publicly_accessible: Some(db.publicly_accessible),
            storage_encrypted: Some(db.storage_encrypted),
            is_cluster: false,
            security_groups: db
                .vpc_security_groups
                .iter()
                .map(|m| SecurityGroupRef {
                    id: m.vpc_security_group_id.clone(),
                    ingress: sg_ingress.get(&m.vpc_security_group_id).cloned(),
                })
                .collect(),
        });
        let id = db
            .db_instance_arn
            .clone()
            .unwrap_or_else(|| ctx.arn("rds", &format!("db:{}", db.db_instance_identifier)));
        out.push(ctx.resource(
            id,
            "aws:rds:db",
            &db.db_instance_identifier,
            spec,
            serde_json::json!({ "DBInstanceIdentifier": db.db_instance_identifier, "PubliclyAccessible": db.publicly_accessible }),
        ));
    }

    // IAM
    if let Some(details) = iam_details {
        out.extend(collect_iam(posture, &mut ctx, details));
    }

    // CloudTrail
    for t in trails.unwrap_or_default() {
        let logging = ctx
            .ok(posture.cloudtrail_trail_status(&t.name))
            .flatten()
            .map(|s| s.is_logging);
        let spec = Spec::CloudTrail(CloudTrail {
            name: t.name.clone(),
            multi_region: Some(t.is_multi_region_trail),
            logging,
            log_file_validation: Some(t.log_file_validation_enabled),
            kms_key_id: t.kms_key_id.clone(),
        });
        let id = t
            .trail_arn
            .clone()
            .unwrap_or_else(|| ctx.arn("cloudtrail", &format!("trail/{}", t.name)));
        out.push(ctx.resource(
            id,
            "aws:cloudtrail:trail",
            &t.name,
            spec,
            serde_json::json!({ "Name": t.name, "HomeRegion": t.home_region }),
        ));
    }

    // EKS
    for c in ctx.ok(posture.eks_clusters()).unwrap_or_default() {
        let spec = Spec::EksCluster(EksCluster {
            name: c.name.clone(),
            endpoint_public_access: Some(c.resources_vpc_config.endpoint_public_access),
            endpoint_private_access: Some(c.resources_vpc_config.endpoint_private_access),
            public_access_cidrs: c.resources_vpc_config.public_access_cidrs.clone(),
        });
        let id = c
            .arn
            .clone()
            .unwrap_or_else(|| ctx.arn("eks", &format!("cluster/{}", c.name)));
        out.push(ctx.resource(
            id,
            "aws:eks:cluster",
            &c.name,
            spec,
            serde_json::json!({ "name": c.name }),
        ));
    }

    Ok(Collected {
        resources: out,
        warnings: ctx.warnings,
    })
}

/// Classify a route table by its default route.
fn route_table_routing(t: &RouteTable) -> SubnetRouting {
    let defaults: Vec<&Route> = t
        .routes
        .iter()
        .filter(|r| {
            r.state.as_deref() != Some("blackhole")
                && (r.destination_cidr_block.as_deref() == Some("0.0.0.0/0")
                    || r.destination_ipv6_cidr_block.as_deref() == Some("::/0"))
        })
        .collect();
    if let Some(igw) = defaults
        .iter()
        .find_map(|r| r.gateway_id.as_deref().filter(|g| g.starts_with("igw-")))
    {
        return SubnetRouting::Public(format!("{}: 0.0.0.0/0 -> {igw}", t.route_table_id));
    }
    match defaults.first() {
        Some(r) => SubnetRouting::Private(format!(
            "{}: 0.0.0.0/0 -> {}, no internet gateway",
            t.route_table_id,
            r.nat_gateway_id
                .clone()
                .or_else(|| r.transit_gateway_id.clone())
                .or_else(|| r.gateway_id.clone())
                .unwrap_or_else(|| "other target".into())
        )),
        None => SubnetRouting::Private(format!("{}: no default route", t.route_table_id)),
    }
}

fn collect_iam(
    posture: &dyn AwsPosture,
    ctx: &mut Ctx<'_>,
    details: AccountAuthorizationDetails,
) -> Vec<Resource> {
    let mut out = Vec::new();
    let mut attachments: HashMap<String, Vec<String>> = HashMap::new();
    let mut inline: Vec<(String, String, serde_json::Value)> = Vec::new(); // (principal arn, name, doc)
    let mut roles: Vec<(String, String, IamRole)> = Vec::new();

    let account = ctx.account.clone();
    let principal_arn = |arn: &Option<String>, kind: &str, name: &str| {
        arn.clone()
            .unwrap_or_else(|| format!("arn:aws:iam::{account}:{kind}/{name}"))
    };

    for u in &details.user_detail_list {
        let arn = principal_arn(&u.arn, "user", &u.user_name);
        for a in &u.attached_managed_policies {
            attachments
                .entry(a.policy_arn.clone())
                .or_default()
                .push(arn.clone());
        }
        for p in &u.user_policy_list {
            inline.push((
                arn.clone(),
                p.policy_name.clone(),
                p.policy_document.clone(),
            ));
        }
    }
    for g in &details.group_detail_list {
        let arn = principal_arn(&g.arn, "group", &g.group_name);
        for a in &g.attached_managed_policies {
            attachments
                .entry(a.policy_arn.clone())
                .or_default()
                .push(arn.clone());
        }
        for p in &g.group_policy_list {
            inline.push((
                arn.clone(),
                p.policy_name.clone(),
                p.policy_document.clone(),
            ));
        }
    }
    for r in &details.role_detail_list {
        let arn = principal_arn(&r.arn, "role", &r.role_name);
        let trust = r
            .assume_role_policy_document
            .as_ref()
            .and_then(PolicyDocument::from_value);
        roles.push((
            arn.clone(),
            r.role_name.clone(),
            IamRole {
                name: r.role_name.clone(),
                arn: Some(arn.clone()),
                trust_policy: trust.map(|d| {
                    Sourced::new(
                        d,
                        "iam:GetAccountAuthorizationDetails AssumeRolePolicyDocument",
                    )
                }),
                trust_policy_unknown: false,
                previous_trust_policy: None,
                instance_profiles: r
                    .instance_profile_list
                    .iter()
                    .filter_map(|p| p.arn.clone().or_else(|| p.instance_profile_name.clone()))
                    .collect(),
            },
        ));
        for a in &r.attached_managed_policies {
            attachments
                .entry(a.policy_arn.clone())
                .or_default()
                .push(arn.clone());
        }
        for p in &r.role_policy_list {
            inline.push((
                arn.clone(),
                p.policy_name.clone(),
                p.policy_document.clone(),
            ));
        }
    }

    for (arn, name, role) in roles {
        out.push(ctx.resource(
            arn.clone(),
            "aws:iam:role",
            &name,
            Spec::IamRole(role),
            serde_json::json!({ "RoleName": name, "Arn": arn }),
        ));
    }

    for p in &details.policies {
        let doc = p
            .policy_version_list
            .iter()
            .find(|v| v.is_default_version || v.version_id == p.default_version_id)
            .and_then(|v| PolicyDocument::from_value(&v.document));
        let kind = if p.arn.starts_with("arn:aws:iam::aws:policy/") {
            IamPolicyKind::AwsManagedAttachment
        } else {
            IamPolicyKind::CustomerManaged
        };
        let spec = Spec::IamPolicy(IamPolicy {
            name: p.policy_name.clone(),
            kind,
            arn: Some(p.arn.clone()),
            document: doc,
            attached_to: attachments.get(&p.arn).cloned().unwrap_or_default(),
        });
        out.push(ctx.resource(
            p.arn.clone(),
            "aws:iam:policy",
            &p.policy_name,
            spec,
            serde_json::json!({ "PolicyName": p.policy_name, "Arn": p.arn, "AttachmentCount": p.attachment_count }),
        ));
    }
    // AWS-managed policies attached but not returned in `Policies` (filtered call).
    for (arn, principals) in &attachments {
        if details.policies.iter().any(|p| &p.arn == arn)
            || !arn.starts_with("arn:aws:iam::aws:policy/")
        {
            continue;
        }
        let name = arn.rsplit('/').next().unwrap_or(arn);
        let doc = (name == "AdministratorAccess").then(|| {
            PolicyDocument::parse(r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}"#)
                .expect("static policy")
        });
        out.push(ctx.resource(
            arn.clone(),
            "aws:iam:policy",
            name,
            Spec::IamPolicy(IamPolicy {
                name: name.to_string(),
                kind: IamPolicyKind::AwsManagedAttachment,
                arn: Some(arn.clone()),
                document: doc,
                attached_to: principals.clone(),
            }),
            serde_json::json!({ "Arn": arn }),
        ));
    }

    for (principal, name, doc) in inline {
        let spec = Spec::IamPolicy(IamPolicy {
            name: name.clone(),
            kind: IamPolicyKind::Inline,
            arn: None,
            document: PolicyDocument::from_value(&doc),
            attached_to: vec![principal.clone()],
        });
        out.push(ctx.resource(
            format!("{principal}/inline-policy/{name}"),
            "aws:iam:inline-policy",
            &name,
            spec,
            serde_json::json!({ "PolicyName": name, "Principal": principal }),
        ));
    }

    for u in &details.user_detail_list {
        let keys = ctx.ok(posture.iam_access_keys(&u.user_name)).flatten();
        let mfa = ctx.ok(posture.iam_mfa_devices(&u.user_name)).flatten();
        let spec = Spec::IamUser(IamUser {
            name: u.user_name.clone(),
            active_access_keys: keys.map(|k| k.iter().filter(|k| k.status == "Active").count()),
            mfa_enabled: mfa.map(|m| !m.is_empty()),
        });
        out.push(ctx.resource(
            principal_arn(&u.arn, "user", &u.user_name),
            "aws:iam:user",
            &u.user_name,
            spec,
            serde_json::json!({ "UserName": u.user_name, "GroupList": u.group_list }),
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIXTURE: &str = r#"{
      "_meta": {"region": "eu-west-1"},
      "sts:GetCallerIdentity": {"Account": "123456789012", "Arn": "arn:aws:sts::123456789012:assumed-role/audit/x"},
      "s3control:GetPublicAccessBlock": {"Error": {"Code": "NoSuchPublicAccessBlockConfiguration", "Message": "not found"}},
      "s3:ListBuckets": {"Buckets": [{"Name": "b1"}, {"Name": "b2"}]},
      "s3:GetBucketPolicy": {"b2": {"Error": {"Code": "AccessDenied", "Message": "Access Denied"}}},
      "ec2:DescribeSecurityGroups": {"SecurityGroups": [{"GroupId": "sg-1", "GroupName": "web", "IpPermissions": [
        {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [], "Ipv6Ranges": [],
         "PrefixListIds": [{"PrefixListId": "pl-1"}], "UserIdGroupPairs": []}]}]},
      "ec2:GetManagedPrefixListEntries": {"pl-1": {"Entries": [{"Cidr": "0.0.0.0/0"}]}},
      "iam:GetAccountAuthorizationDetails": {
        "UserDetailList": [{"UserName": "bob", "UserPolicyList": [{"PolicyName": "inline",
           "PolicyDocument": "%7B%22Statement%22%3A%5B%7B%22Effect%22%3A%22Allow%22%2C%22Action%22%3A%22%2A%22%2C%22Resource%22%3A%22%2A%22%7D%5D%7D"}],
          "AttachedManagedPolicies": [{"PolicyName": "AdministratorAccess", "PolicyArn": "arn:aws:iam::aws:policy/AdministratorAccess"}]}],
        "GroupDetailList": [], "RoleDetailList": [], "Policies": []}
    }"#;

    #[test]
    fn collects_normalised_resources_from_fixture() {
        let posture = FixturePosture::parse(FIXTURE).unwrap();
        let c = collect(&posture, "aws.json").unwrap();
        let get = |id: &str| {
            c.resources
                .iter()
                .find(|r| r.id == id)
                .unwrap_or_else(|| panic!("{id}"))
        };

        let Spec::AwsAccount(acct) = &get("arn:aws:iam::123456789012:root").spec else {
            panic!()
        };
        let pab = acct.s3_public_access_block.as_ref().unwrap();
        assert_eq!(
            pab.value,
            model::PublicAccessBlock::default(),
            "missing config = all off"
        );
        assert_eq!(
            acct.trail_count, None,
            "CloudTrail not captured is not 'no trails'"
        );

        let Spec::SecurityGroup(sg) =
            &get("arn:aws:ec2:eu-west-1:123456789012:security-group/sg-1").spec
        else {
            panic!()
        };
        assert_eq!(
            sg.ingress[0].prefix_lists[0].entries.as_deref(),
            Some(&["0.0.0.0/0".to_string()][..])
        );

        let Spec::IamPolicy(inline) =
            &get("arn:aws:iam::123456789012:user/bob/inline-policy/inline").spec
        else {
            panic!()
        };
        assert!(
            inline
                .document
                .as_ref()
                .unwrap()
                .statements()
                .any(|s| s.is_full_admin())
        );
        let Spec::IamPolicy(admin) = &get("arn:aws:iam::aws:policy/AdministratorAccess").spec
        else {
            panic!()
        };
        assert_eq!(admin.attached_to, ["arn:aws:iam::123456789012:user/bob"]);

        assert_eq!(
            c.warnings.len(),
            1,
            "AccessDenied on one bucket is a warning, not a failure"
        );
        assert!(c.warnings[0].contains("AccessDenied"));
    }
}

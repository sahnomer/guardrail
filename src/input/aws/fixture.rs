//! [`AwsPosture`] backed by an `aws.json` snapshot (the scenario catalog format).
//!
//! Top-level keys are `"service:Operation"`. Account/region-wide operations hold the API response
//! directly; per-resource operations hold a map keyed by the resource name (bucket name, user
//! name, prefix list id, trail name, cluster name). An API error is recorded in its real shape:
//!
//! ```json
//! "s3:GetBucketPolicy": {
//!   "public-assets": { "Policy": "{\"Version\":\"2012-10-17\",...}" },
//!   "private-logs":  { "Error": { "Code": "NoSuchBucketPolicy", "Message": "The bucket policy does not exist" } }
//! }
//! ```

use serde::de::DeserializeOwned;
use serde_json::{Map, Value};

use super::types::*;
use super::{AwsPosture, PostureError, PostureResult};

/// Error codes that mean "this configuration does not exist" rather than a failure.
const NOT_FOUND_CODES: &[&str] = &[
    "NoSuchBucketPolicy",
    "NoSuchPublicAccessBlockConfiguration",
    "OwnershipControlsNotFoundError",
    "ServerSideEncryptionConfigurationNotFoundError",
    "InvalidPrefixListID.NotFound",
    "NoSuchEntity",
    "TrailNotFoundException",
    "ResourceNotFoundException",
];

pub struct FixturePosture {
    data: Map<String, Value>,
    region: String,
}

impl FixturePosture {
    pub fn parse(text: &str) -> anyhow::Result<Self> {
        let value: Value = serde_json::from_str(text)?;
        let Value::Object(data) = value else {
            anyhow::bail!("aws.json must be a JSON object keyed by \"service:Operation\"");
        };
        let region = data
            .get("_meta")
            .and_then(|m| m.get("region"))
            .and_then(Value::as_str)
            .unwrap_or("us-east-1")
            .to_string();
        Ok(Self { data, region })
    }

    fn decode<T: DeserializeOwned>(op: &str, v: &Value) -> PostureResult<Option<T>> {
        if let Some(err) = v.get("Error") {
            let code = err.get("Code").and_then(Value::as_str).unwrap_or("Unknown");
            if NOT_FOUND_CODES.contains(&code) {
                return Ok(None);
            }
            return Err(PostureError::Api {
                operation: op.to_string(),
                code: code.to_string(),
                message: err
                    .get("Message")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
            });
        }
        serde_json::from_value(v.clone())
            .map(Some)
            .map_err(|source| PostureError::Decode {
                operation: op.to_string(),
                source,
            })
    }

    /// Account/region-wide operation. A missing key means the snapshot did not capture it,
    /// which is different from "captured and not configured".
    fn global<T: DeserializeOwned>(&self, op: &str) -> PostureResult<Option<T>> {
        match self.data.get(op) {
            Some(v) => Self::decode(op, v),
            None => Err(PostureError::NotCaptured {
                operation: op.to_string(),
            }),
        }
    }

    /// Elastic Load Balancing v2 operation, keyed `elbv2:Op` (CLI name) or
    /// `elasticloadbalancing:Op` (IAM/API name).
    fn elbv2<T: DeserializeOwned>(&self, op: &str) -> PostureResult<Option<T>> {
        let api = format!("elasticloadbalancing:{op}");
        if self.data.contains_key(&api) {
            self.global(&api)
        } else {
            self.global(&format!("elbv2:{op}"))
        }
    }

    /// Per-resource operation keyed by resource name. An omitted entry for a resource means the
    /// configuration does not exist (the snapshot convention), like a `NoSuch*` error.
    fn per<T: DeserializeOwned>(&self, op: &str, key: &str) -> PostureResult<Option<T>> {
        match self.data.get(op).and_then(|m| m.get(key)) {
            Some(v) => Self::decode(op, v),
            None => Ok(None),
        }
    }
}

impl AwsPosture for FixturePosture {
    fn region(&self) -> String {
        self.region.clone()
    }

    fn caller_identity(&self) -> PostureResult<Option<CallerIdentity>> {
        self.global("sts:GetCallerIdentity")
    }

    fn s3_account_public_access_block(
        &self,
    ) -> PostureResult<Option<PublicAccessBlockConfiguration>> {
        Ok(self
            .global::<GetPublicAccessBlockOutput>("s3control:GetPublicAccessBlock")?
            .map(|o| o.public_access_block_configuration))
    }

    fn s3_list_buckets(&self) -> PostureResult<Vec<Bucket>> {
        Ok(self
            .global::<ListBucketsOutput>("s3:ListBuckets")?
            .map(|o| o.buckets)
            .unwrap_or_default())
    }

    fn s3_bucket_policy(&self, bucket: &str) -> PostureResult<Option<String>> {
        Ok(self
            .per::<GetBucketPolicyOutput>("s3:GetBucketPolicy", bucket)?
            .map(|o| o.policy))
    }

    fn s3_bucket_public_access_block(
        &self,
        bucket: &str,
    ) -> PostureResult<Option<PublicAccessBlockConfiguration>> {
        Ok(self
            .per::<GetPublicAccessBlockOutput>("s3:GetPublicAccessBlock", bucket)?
            .map(|o| o.public_access_block_configuration))
    }

    fn s3_bucket_acl(&self, bucket: &str) -> PostureResult<Option<GetBucketAclOutput>> {
        self.per("s3:GetBucketAcl", bucket)
    }

    fn s3_bucket_ownership_controls(&self, bucket: &str) -> PostureResult<Option<String>> {
        Ok(self
            .per::<GetBucketOwnershipControlsOutput>("s3:GetBucketOwnershipControls", bucket)?
            .and_then(|o| o.ownership_controls.rules.into_iter().next())
            .map(|r| r.object_ownership))
    }

    fn s3_bucket_encryption(
        &self,
        bucket: &str,
    ) -> PostureResult<Option<ServerSideEncryptionByDefault>> {
        Ok(self
            .per::<GetBucketEncryptionOutput>("s3:GetBucketEncryption", bucket)?
            .and_then(|o| {
                o.server_side_encryption_configuration
                    .rules
                    .into_iter()
                    .find_map(|r| r.apply_server_side_encryption_by_default)
            }))
    }

    fn ec2_security_groups(&self) -> PostureResult<Vec<SecurityGroup>> {
        Ok(self
            .global::<DescribeSecurityGroupsOutput>("ec2:DescribeSecurityGroups")?
            .map(|o| o.security_groups)
            .unwrap_or_default())
    }

    fn ec2_prefix_list_entries(&self, id: &str) -> PostureResult<Option<Vec<PrefixListEntry>>> {
        Ok(self
            .per::<GetManagedPrefixListEntriesOutput>("ec2:GetManagedPrefixListEntries", id)?
            .map(|o| o.entries))
    }

    fn ec2_instances(&self) -> PostureResult<Vec<Instance>> {
        Ok(self
            .global::<DescribeInstancesOutput>("ec2:DescribeInstances")?
            .map(|o| {
                o.reservations
                    .into_iter()
                    .flat_map(|r| r.instances)
                    .collect()
            })
            .unwrap_or_default())
    }

    fn ec2_subnets(&self) -> PostureResult<Vec<Subnet>> {
        Ok(self
            .global::<DescribeSubnetsOutput>("ec2:DescribeSubnets")?
            .map(|o| o.subnets)
            .unwrap_or_default())
    }

    fn ec2_route_tables(&self) -> PostureResult<Vec<RouteTable>> {
        Ok(self
            .global::<DescribeRouteTablesOutput>("ec2:DescribeRouteTables")?
            .map(|o| o.route_tables)
            .unwrap_or_default())
    }

    fn elbv2_load_balancers(&self) -> PostureResult<Vec<LoadBalancer>> {
        Ok(self
            .elbv2::<DescribeLoadBalancersOutput>("DescribeLoadBalancers")?
            .map(|o| o.load_balancers)
            .unwrap_or_default())
    }

    fn elbv2_target_groups(&self) -> PostureResult<Vec<TargetGroup>> {
        Ok(self
            .elbv2::<DescribeTargetGroupsOutput>("DescribeTargetGroups")?
            .map(|o| o.target_groups)
            .unwrap_or_default())
    }

    fn elbv2_target_health(&self, target_group_arn: &str) -> PostureResult<Vec<String>> {
        let op = if self
            .data
            .contains_key("elasticloadbalancing:DescribeTargetHealth")
        {
            "elasticloadbalancing:DescribeTargetHealth"
        } else {
            "elbv2:DescribeTargetHealth"
        };
        Ok(self
            .per::<DescribeTargetHealthOutput>(op, target_group_arn)?
            .map(|o| {
                o.target_health_descriptions
                    .into_iter()
                    .map(|d| d.target.id)
                    .collect()
            })
            .unwrap_or_default())
    }

    fn ec2_ebs_encryption_by_default(&self) -> PostureResult<Option<bool>> {
        Ok(self
            .global::<GetEbsEncryptionByDefaultOutput>("ec2:GetEbsEncryptionByDefault")?
            .map(|o| o.ebs_encryption_by_default))
    }

    fn ec2_volumes(&self) -> PostureResult<Vec<Volume>> {
        Ok(self
            .global::<DescribeVolumesOutput>("ec2:DescribeVolumes")?
            .map(|o| o.volumes)
            .unwrap_or_default())
    }

    fn rds_db_instances(&self) -> PostureResult<Vec<DbInstance>> {
        Ok(self
            .global::<DescribeDbInstancesOutput>("rds:DescribeDBInstances")?
            .map(|o| o.db_instances)
            .unwrap_or_default())
    }

    fn iam_account_authorization_details(&self) -> PostureResult<AccountAuthorizationDetails> {
        Ok(self
            .global("iam:GetAccountAuthorizationDetails")?
            .unwrap_or_default())
    }

    fn iam_access_keys(&self, user: &str) -> PostureResult<Option<Vec<AccessKeyMetadata>>> {
        Ok(self
            .per::<ListAccessKeysOutput>("iam:ListAccessKeys", user)?
            .map(|o| o.access_key_metadata))
    }

    fn iam_mfa_devices(&self, user: &str) -> PostureResult<Option<Vec<MfaDevice>>> {
        Ok(self
            .per::<ListMfaDevicesOutput>("iam:ListMFADevices", user)?
            .map(|o| o.mfa_devices))
    }

    fn cloudtrail_trails(&self) -> PostureResult<Vec<Trail>> {
        Ok(self
            .global::<DescribeTrailsOutput>("cloudtrail:DescribeTrails")?
            .map(|o| o.trail_list)
            .unwrap_or_default())
    }

    fn cloudtrail_trail_status(&self, name: &str) -> PostureResult<Option<GetTrailStatusOutput>> {
        self.per("cloudtrail:GetTrailStatus", name)
    }

    fn eks_clusters(&self) -> PostureResult<Vec<EksClusterDescription>> {
        let Some(clusters) = self
            .data
            .get("eks:DescribeCluster")
            .and_then(Value::as_object)
        else {
            return Err(PostureError::NotCaptured {
                operation: "eks:DescribeCluster".into(),
            });
        };
        let mut out = Vec::new();
        for v in clusters.values() {
            if let Some(o) = Self::decode::<DescribeClusterOutput>("eks:DescribeCluster", v)? {
                out.push(o.cluster);
            }
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn not_found_errors_become_none_and_others_are_errors() {
        let f = FixturePosture::parse(
            r#"{
              "s3:GetBucketPolicy": {
                "a": {"Error": {"Code": "NoSuchBucketPolicy", "Message": "The bucket policy does not exist"}},
                "b": {"Error": {"Code": "AccessDenied", "Message": "Access Denied"}},
                "c": {"Policy": "{\"Statement\":[]}"}
              }
            }"#,
        )
        .unwrap();
        assert!(f.s3_bucket_policy("a").unwrap().is_none());
        assert!(matches!(
            f.s3_bucket_policy("b"),
            Err(PostureError::Api { ref code, .. }) if code == "AccessDenied"
        ));
        assert!(f.s3_bucket_policy("c").unwrap().is_some());
        assert!(f.s3_bucket_policy("missing").unwrap().is_none());
    }
}

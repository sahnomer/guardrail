#!/usr/bin/env python3
"""Capture a read-only AWS posture snapshot in guardrail's aws.json format.

Every call is a Describe/Get/List API, made through the AWS CLI with your current credentials.
Nothing is created or changed. Top-level keys are "service:Operation". Per-resource operations
hold a map keyed by resource name. API errors are recorded in their real shape
({"Error": {"Code", "Message"}}), so "no bucket policy" stays distinguishable from "access denied".

    python3 scripts/collect-aws-snapshot.py --region us-east-1 -o snapshot.json [--profile p]
    guardrail scan --aws-fixture snapshot.json

The snapshot contains account data (ARNs, policies, IPs). Keep it out of version control.
"""

import argparse
import json
import re
import subprocess
import sys
from datetime import datetime, timezone

ERR_RE = re.compile(r"An error occurred \(([^)]+)\)[^:]*:\s*(.*)", re.S)


class Aws:
    def __init__(self, region, profile):
        self.region = region
        self.profile = profile
        self.calls = 0

    def call(self, service, op, *args, region=None):
        cmd = ["aws", service, op, "--output", "json", "--region", region or self.region]
        if self.profile:
            cmd += ["--profile", self.profile]
        cmd += list(args)
        self.calls += 1
        p = subprocess.run(cmd, capture_output=True, text=True)
        if p.returncode == 0:
            return json.loads(p.stdout) if p.stdout.strip() else {}
        m = ERR_RE.search(p.stderr)
        code, msg = (m.group(1), m.group(2).strip()) if m else ("CliError", p.stderr.strip()[:300])
        return {"Error": {"Code": code, "Message": msg}}


def ok(v):
    return isinstance(v, dict) and "Error" not in v


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--region", required=True)
    ap.add_argument("--profile")
    ap.add_argument("-o", "--out", required=True)
    a = ap.parse_args()
    aws = Aws(a.region, a.profile)
    snap = {
        "_meta": {
            "region": a.region,
            "captured_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "note": "captured by guardrail/scripts/collect-aws-snapshot.py (read-only AWS CLI calls)",
        }
    }

    ident = aws.call("sts", "get-caller-identity")
    snap["sts:GetCallerIdentity"] = ident
    account = ident.get("Account") if ok(ident) else None

    # --- S3 (global listing, per-bucket config) ---
    if account:
        snap["s3control:GetPublicAccessBlock"] = aws.call("s3control", "get-public-access-block", "--account-id", account)
    buckets = aws.call("s3api", "list-buckets")
    snap["s3:ListBuckets"] = buckets
    names = [b["Name"] for b in buckets.get("Buckets", [])] if ok(buckets) else []
    for key, op in [
        ("s3:GetBucketPolicy", "get-bucket-policy"),
        ("s3:GetPublicAccessBlock", "get-public-access-block"),
        ("s3:GetBucketAcl", "get-bucket-acl"),
        ("s3:GetBucketOwnershipControls", "get-bucket-ownership-controls"),
        ("s3:GetBucketEncryption", "get-bucket-encryption"),
    ]:
        snap[key] = {n: aws.call("s3api", op, "--bucket", n) for n in names}

    # --- EC2 / VPC (regional) ---
    sgs = aws.call("ec2", "describe-security-groups")
    snap["ec2:DescribeSecurityGroups"] = sgs
    pls = set()
    if ok(sgs):
        for g in sgs.get("SecurityGroups", []):
            for perm in g.get("IpPermissions", []) + g.get("IpPermissionsEgress", []):
                for pl in perm.get("PrefixListIds", []):
                    pls.add(pl["PrefixListId"])
    snap["ec2:GetManagedPrefixListEntries"] = {
        pl: aws.call("ec2", "get-managed-prefix-list-entries", "--prefix-list-id", pl) for pl in sorted(pls)
    }
    snap["ec2:DescribeInstances"] = aws.call("ec2", "describe-instances")
    snap["ec2:DescribeSubnets"] = aws.call("ec2", "describe-subnets")
    snap["ec2:DescribeRouteTables"] = aws.call("ec2", "describe-route-tables")
    snap["ec2:GetEbsEncryptionByDefault"] = aws.call("ec2", "get-ebs-encryption-by-default")
    snap["ec2:DescribeVolumes"] = aws.call("ec2", "describe-volumes")
    snap["rds:DescribeDBInstances"] = aws.call("rds", "describe-db-instances")

    # --- IAM (global) ---
    iam = aws.call("iam", "get-account-authorization-details")
    snap["iam:GetAccountAuthorizationDetails"] = iam
    users = [u["UserName"] for u in iam.get("UserDetailList", [])] if ok(iam) else []
    snap["iam:ListAccessKeys"] = {u: aws.call("iam", "list-access-keys", "--user-name", u) for u in users}
    snap["iam:ListMFADevices"] = {u: aws.call("iam", "list-mfa-devices", "--user-name", u) for u in users}

    # --- CloudTrail ---
    trails = aws.call("cloudtrail", "describe-trails")
    snap["cloudtrail:DescribeTrails"] = trails
    snap["cloudtrail:GetTrailStatus"] = {
        t["Name"]: aws.call("cloudtrail", "get-trail-status", "--name", t.get("TrailARN", t["Name"]),
                            region=t.get("HomeRegion"))
        for t in (trails.get("trailList", []) if ok(trails) else [])
    }

    # --- EKS ---
    clusters = aws.call("eks", "list-clusters")
    snap["eks:DescribeCluster"] = {
        c: aws.call("eks", "describe-cluster", "--name", c)
        for c in (clusters.get("clusters", []) if ok(clusters) else [])
    }

    with open(a.out, "w") as f:
        json.dump(snap, f, indent=1, default=str)
    errors = sorted({
        f"{k}: {v['Error']['Code']}"
        for k, v in snap.items() if isinstance(v, dict) and "Error" in v
    })
    print(f"{aws.calls} read-only calls, {len(names)} bucket(s), {len(users)} IAM user(s) -> {a.out}", file=sys.stderr)
    for e in errors:
        print(f"  note: {e}", file=sys.stderr)


if __name__ == "__main__":
    main()

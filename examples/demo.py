"""Run Klaron against a fake, in-memory AWS account — no real AWS needed.

This seeds a moto-mocked account with a realistic mix of compliant and
non-compliant resources, then prints a NIS2 + ISO 27001 gap report and also
writes it to demo-report.md.

    python examples/demo.py

Requires the dev extra (moto):  pip install -e ".[dev]"
"""

from __future__ import annotations

from pathlib import Path

import boto3
from moto import mock_aws

from klaron.aws.context import ScanContext
from klaron.engine import scan
from klaron.report import markdown

REGION = "eu-west-1"


def seed(region: str) -> None:
    """Create a deliberately mixed-compliance environment."""
    s3 = boto3.client("s3", region_name=region)

    # A well-configured bucket (encrypted + public access blocked) -> passes.
    s3.create_bucket(Bucket="acme-secure-logs", CreateBucketConfiguration={"LocationConstraint": region})
    s3.put_bucket_encryption(
        Bucket="acme-secure-logs",
        ServerSideEncryptionConfiguration={"Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "aws:kms"}}]},
    )
    s3.put_public_access_block(
        Bucket="acme-secure-logs",
        PublicAccessBlockConfiguration={
            "BlockPublicAcls": True, "IgnorePublicAcls": True,
            "BlockPublicPolicy": True, "RestrictPublicBuckets": True,
        },
    )

    # A neglected bucket: no encryption, no public-access block -> fails.
    s3.create_bucket(Bucket="acme-legacy-uploads", CreateBucketConfiguration={"LocationConstraint": region})

    # Strong IAM password policy -> passes.
    iam = boto3.client("iam", region_name=region)
    iam.update_account_password_policy(
        MinimumPasswordLength=16, RequireSymbols=True, RequireNumbers=True,
        RequireUppercaseCharacters=True, RequireLowercaseCharacters=True,
    )

    # A logging, multi-region CloudTrail trail -> passes.
    ct = boto3.client("cloudtrail", region_name=region)
    s3.create_bucket(Bucket="acme-trail-bucket", CreateBucketConfiguration={"LocationConstraint": region})
    s3.put_bucket_policy(
        Bucket="acme-trail-bucket",
        Policy=(
            '{"Version":"2012-10-17","Statement":['
            '{"Sid":"AclCheck","Effect":"Allow","Principal":{"Service":"cloudtrail.amazonaws.com"},'
            '"Action":"s3:GetBucketAcl","Resource":"arn:aws:s3:::acme-trail-bucket"},'
            '{"Sid":"Write","Effect":"Allow","Principal":{"Service":"cloudtrail.amazonaws.com"},'
            '"Action":"s3:PutObject","Resource":"arn:aws:s3:::acme-trail-bucket/*"}]}'
        ),
    )
    ct.create_trail(Name="org-trail", S3BucketName="acme-trail-bucket", IsMultiRegionTrail=True)
    ct.start_logging(Name="org-trail")

    # EBS encryption-by-default ON -> passes.  (Root MFA stays off -> fails.)
    boto3.client("ec2", region_name=region).enable_ebs_encryption_by_default()


def main() -> None:
    with mock_aws():
        seed(REGION)
        ctx = ScanContext(
            session=boto3.session.Session(region_name=REGION),
            regions=[REGION],
            account_id="123456789012 (DEMO)",
        )
        report = markdown.render(scan(ctx, ["nis2", "iso27001"]))

    print(report)
    out = Path("demo-report.md")
    out.write_text(report)
    print(f"\n[written to {out.resolve()}]")


if __name__ == "__main__":
    main()

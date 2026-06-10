"""Run Klaron against a fake, in-memory AWS account — no real AWS needed.

Seeds a moto-mocked account with a realistic mix of compliant and
non-compliant resources, then scans it. Used by the ``klaron demo`` command
and ``examples/demo.py``.

``moto`` is a dev/demo-only dependency, so it is imported lazily: importing this
module never requires it; only :func:`run_demo` does.
"""

from __future__ import annotations

import boto3

from klaron.aws.context import ScanContext
from klaron.engine import ScanResult, scan

DEMO_REGION = "eu-west-1"
DEMO_ACCOUNT = "123456789012 (DEMO)"


class MotoNotInstalled(RuntimeError):
    """Raised when the demo is run without the optional ``moto`` dependency."""

    def __init__(self) -> None:
        super().__init__(
            "The demo needs the optional 'moto' dependency. "
            'Install it with:  pip install "klaron[demo]"'
        )


def seed(region: str) -> None:
    """Create a deliberately mixed-compliance environment in the mocked account."""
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


def run_demo(framework_slugs: list[str] | None = None, region: str = DEMO_REGION) -> ScanResult:
    """Seed a mocked account and scan it. Returns the ScanResult."""
    try:
        from moto import mock_aws
    except ImportError as e:  # pragma: no cover - exercised only without the extra
        raise MotoNotInstalled() from e

    slugs = framework_slugs or ["nis2", "iso27001"]
    with mock_aws():
        seed(region)
        ctx = ScanContext(
            session=boto3.session.Session(region_name=region),
            regions=[region],
            account_id=DEMO_ACCOUNT,
        )
        return scan(ctx, slugs)

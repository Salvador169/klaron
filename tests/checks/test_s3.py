from klaron.checks.base import Status
from klaron.checks.s3 import S3DefaultEncryption, S3PublicAccessBlock
from tests.conftest import REGION


def _status_for(findings, resource):
    return next(f.status for f in findings if f.resource == resource)


def test_default_encryption_pass_and_fail(ctx):
    s3 = ctx.client("s3")
    s3.create_bucket(Bucket="plain", CreateBucketConfiguration={"LocationConstraint": REGION})
    s3.create_bucket(Bucket="encrypted", CreateBucketConfiguration={"LocationConstraint": REGION})
    s3.put_bucket_encryption(
        Bucket="encrypted",
        ServerSideEncryptionConfiguration={
            "Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}}]
        },
    )

    findings = S3DefaultEncryption().run(ctx)
    assert _status_for(findings, "encrypted") == Status.PASS
    assert _status_for(findings, "plain") == Status.FAIL


def test_default_encryption_not_applicable_when_no_buckets(ctx):
    findings = S3DefaultEncryption().run(ctx)
    assert len(findings) == 1
    assert findings[0].status == Status.NOT_APPLICABLE


def test_public_access_block(ctx):
    s3 = ctx.client("s3")
    s3.create_bucket(Bucket="open", CreateBucketConfiguration={"LocationConstraint": REGION})
    s3.create_bucket(Bucket="locked", CreateBucketConfiguration={"LocationConstraint": REGION})
    s3.put_public_access_block(
        Bucket="locked",
        PublicAccessBlockConfiguration={
            "BlockPublicAcls": True,
            "IgnorePublicAcls": True,
            "BlockPublicPolicy": True,
            "RestrictPublicBuckets": True,
        },
    )

    findings = S3PublicAccessBlock().run(ctx)
    assert _status_for(findings, "locked") == Status.PASS
    assert _status_for(findings, "open") == Status.FAIL

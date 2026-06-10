"""S3 compliance checks."""

from __future__ import annotations

from botocore.exceptions import ClientError

from klaron.aws.context import ScanContext
from klaron.checks.base import Check, Finding, register


@register
class S3DefaultEncryption(Check):
    id = "s3_default_encryption"
    title = "S3 buckets enforce default (server-side) encryption"
    service = "s3"
    severity = "high"
    scope = "global"

    def run(self, ctx: ScanContext) -> list[Finding]:
        s3 = ctx.client("s3")
        buckets = s3.list_buckets().get("Buckets", [])
        if not buckets:
            return [self.not_applicable(message="No S3 buckets in this account.")]

        findings: list[Finding] = []
        for b in buckets:
            name = b["Name"]
            try:
                rules = (
                    s3.get_bucket_encryption(Bucket=name)
                    .get("ServerSideEncryptionConfiguration", {})
                    .get("Rules", [])
                )
            except ClientError as e:
                if e.response["Error"]["Code"] == "ServerSideEncryptionConfigurationNotFoundError":
                    findings.append(self.failed(name, message="No default encryption configured."))
                    continue
                raise
            algo = (
                rules[0].get("ApplyServerSideEncryptionByDefault", {}).get("SSEAlgorithm")
                if rules
                else None
            )
            if algo:
                findings.append(self.passed(name, message=f"Default encryption: {algo}.", algorithm=algo))
            else:
                findings.append(self.failed(name, message="Encryption config present but no default rule."))
        return findings


@register
class S3PublicAccessBlock(Check):
    id = "s3_public_access_block"
    title = "S3 buckets block all public access"
    service = "s3"
    severity = "critical"
    scope = "global"

    _ALL_BLOCKED = (
        "BlockPublicAcls",
        "IgnorePublicAcls",
        "BlockPublicPolicy",
        "RestrictPublicBuckets",
    )

    def run(self, ctx: ScanContext) -> list[Finding]:
        s3 = ctx.client("s3")
        buckets = s3.list_buckets().get("Buckets", [])
        if not buckets:
            return [self.not_applicable(message="No S3 buckets in this account.")]

        findings: list[Finding] = []
        for b in buckets:
            name = b["Name"]
            try:
                cfg = s3.get_public_access_block(Bucket=name)["PublicAccessBlockConfiguration"]
            except ClientError as e:
                if e.response["Error"]["Code"] == "NoSuchPublicAccessBlockConfiguration":
                    findings.append(self.failed(name, message="No public access block configured."))
                    continue
                raise
            missing = [k for k in self._ALL_BLOCKED if not cfg.get(k)]
            if missing:
                findings.append(
                    self.failed(name, message=f"Public access not fully blocked: {', '.join(missing)}.", missing=missing)
                )
            else:
                findings.append(self.passed(name, message="All public access blocked."))
        return findings

"""EC2 / EBS compliance checks (regional)."""

from __future__ import annotations

from klaron.aws.context import ScanContext
from klaron.checks.base import Check, Finding, register


@register
class EbsEncryptionByDefault(Check):
    id = "ebs_encryption_by_default"
    title = "EBS encryption-by-default is enabled in each region"
    service = "ec2"
    severity = "high"
    scope = "regional"

    def run(self, ctx: ScanContext) -> list[Finding]:
        findings: list[Finding] = []
        for region in ctx.regions:
            ec2 = ctx.client("ec2", region)
            enabled = ec2.get_ebs_encryption_by_default().get("EbsEncryptionByDefault", False)
            resource = f"ebs-default@{region}"
            if enabled:
                findings.append(self.passed(resource, region=region, message="EBS encryption-by-default is on."))
            else:
                findings.append(self.failed(resource, region=region, message="EBS encryption-by-default is off."))
        return findings

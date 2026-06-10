"""IAM compliance checks (account-level, global)."""

from __future__ import annotations

from botocore.exceptions import ClientError

from klaron.aws.context import ScanContext
from klaron.checks.base import Check, Finding, register


@register
class RootMfaEnabled(Check):
    id = "root_mfa_enabled"
    title = "MFA is enabled on the AWS account root user"
    service = "iam"
    severity = "critical"
    scope = "global"

    def run(self, ctx: ScanContext) -> list[Finding]:
        iam = ctx.client("iam")
        summary = iam.get_account_summary().get("SummaryMap", {})
        enabled = bool(summary.get("AccountMFAEnabled", 0))
        resource = f"root@{ctx.account_id}"
        if enabled:
            return [self.passed(resource, message="Root account has MFA enabled.")]
        return [self.failed(resource, message="Root account does NOT have MFA enabled.")]


@register
class IamPasswordPolicy(Check):
    id = "iam_password_policy"
    title = "A strong IAM account password policy is configured"
    service = "iam"
    severity = "high"
    scope = "global"

    # Minimum bar; tightened policies still pass.
    _MIN_LENGTH = 14

    def run(self, ctx: ScanContext) -> list[Finding]:
        iam = ctx.client("iam")
        resource = f"account@{ctx.account_id}"
        try:
            policy = iam.get_account_password_policy()["PasswordPolicy"]
        except ClientError as e:
            if e.response["Error"]["Code"] == "NoSuchEntity":
                return [self.failed(resource, message="No account password policy is set.")]
            raise

        weaknesses = []
        if policy.get("MinimumPasswordLength", 0) < self._MIN_LENGTH:
            weaknesses.append(f"min length < {self._MIN_LENGTH}")
        for flag, label in (
            ("RequireSymbols", "symbols"),
            ("RequireNumbers", "numbers"),
            ("RequireUppercaseCharacters", "uppercase"),
            ("RequireLowercaseCharacters", "lowercase"),
        ):
            if not policy.get(flag):
                weaknesses.append(f"no required {label}")

        if weaknesses:
            return [self.failed(resource, message=f"Weak password policy: {', '.join(weaknesses)}.", weaknesses=weaknesses)]
        return [self.passed(resource, message="Password policy meets the minimum bar.")]

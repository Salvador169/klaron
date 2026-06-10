from klaron.checks.base import Status
from klaron.checks.iam import IamPasswordPolicy, RootMfaEnabled


def test_password_policy_missing_is_fail(ctx):
    findings = IamPasswordPolicy().run(ctx)
    assert findings[0].status == Status.FAIL


def test_password_policy_strong_is_pass(ctx):
    ctx.client("iam").update_account_password_policy(
        MinimumPasswordLength=16,
        RequireSymbols=True,
        RequireNumbers=True,
        RequireUppercaseCharacters=True,
        RequireLowercaseCharacters=True,
    )
    findings = IamPasswordPolicy().run(ctx)
    assert findings[0].status == Status.PASS


def test_root_mfa_default_is_fail(ctx):
    # A fresh moto account has no root MFA configured.
    findings = RootMfaEnabled().run(ctx)
    assert findings[0].status == Status.FAIL

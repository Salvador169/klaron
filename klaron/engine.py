"""The scan engine: run checks, collect findings, build a per-control report model."""

from __future__ import annotations

from dataclasses import dataclass, field

from klaron.aws.context import ScanContext
from klaron.checks.base import REGISTRY, Check, Finding, Status, all_checks
from klaron.frameworks.loader import Framework, load_framework


@dataclass
class ControlResult:
    """A framework control plus the findings of every check mapped to it."""

    control_id: str
    title: str
    source: str
    mapped_checks: list[str]
    findings: list[Finding] = field(default_factory=list)

    @property
    def assessed(self) -> bool:
        return bool(self.mapped_checks)

    @property
    def status(self) -> Status:
        """Roll up findings into a single control verdict."""
        if not self.assessed:
            return Status.NOT_APPLICABLE  # not assessed by Klaron
        statuses = {f.status for f in self.findings}
        if Status.FAIL in statuses:
            return Status.FAIL
        if Status.ERROR in statuses:
            return Status.ERROR
        if statuses == {Status.NOT_APPLICABLE}:
            return Status.NOT_APPLICABLE
        return Status.PASS


@dataclass
class ScanResult:
    account_id: str
    regions: list[str]
    findings: list[Finding]
    frameworks: dict[str, list[ControlResult]]  # slug -> control results

    def gaps(self, slug: str) -> list[ControlResult]:
        return [c for c in self.frameworks[slug] if c.status in (Status.FAIL, Status.ERROR)]


def run_checks(ctx: ScanContext, checks: list[Check] | None = None) -> list[Finding]:
    """Run each check, isolating failures so one broken check can't abort the scan."""
    checks = checks if checks is not None else all_checks()
    findings: list[Finding] = []
    for check in checks:
        try:
            findings.extend(check.run(ctx))
        except Exception as e:  # noqa: BLE001 - a failing check becomes an ERROR finding
            findings.append(
                Finding(
                    check_id=check.id,
                    status=Status.ERROR,
                    resource=f"account@{ctx.account_id}",
                    message=f"Check failed to run: {type(e).__name__}: {e}",
                )
            )
    return findings


def build_framework_results(slug: str, findings: list[Finding]) -> tuple[Framework, list[ControlResult]]:
    """Group findings under each control of the given framework."""
    fw = load_framework(slug)
    by_check: dict[str, list[Finding]] = {}
    for f in findings:
        by_check.setdefault(f.check_id, []).append(f)

    results: list[ControlResult] = []
    for control in fw.controls:
        cr = ControlResult(
            control_id=control.id,
            title=control.title,
            source=control.source,
            mapped_checks=control.checks,
        )
        for cid in control.checks:
            cr.findings.extend(by_check.get(cid, []))
        results.append(cr)
    return fw, results


def scan(ctx: ScanContext, framework_slugs: list[str]) -> ScanResult:
    findings = run_checks(ctx)
    frameworks = {slug: build_framework_results(slug, findings)[1] for slug in framework_slugs}
    return ScanResult(
        account_id=ctx.account_id,
        regions=ctx.regions,
        findings=findings,
        frameworks=frameworks,
    )

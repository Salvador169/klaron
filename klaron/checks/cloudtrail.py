"""CloudTrail compliance checks."""

from __future__ import annotations

from klaron.aws.context import ScanContext
from klaron.checks.base import Check, Finding, register


@register
class CloudTrailEnabled(Check):
    id = "cloudtrail_enabled"
    title = "At least one multi-region CloudTrail trail is logging"
    service = "cloudtrail"
    severity = "high"
    scope = "global"

    def run(self, ctx: ScanContext) -> list[Finding]:
        ct = ctx.client("cloudtrail")
        trails = ct.describe_trails(includeShadowTrails=False).get("trailList", [])
        resource = f"account@{ctx.account_id}"

        multi_region = [t for t in trails if t.get("IsMultiRegionTrail")]
        if not multi_region:
            if trails:
                return [self.failed(resource, message="Trails exist but none are multi-region.")]
            return [self.failed(resource, message="No CloudTrail trails configured.")]

        # A trail can exist but be stopped; confirm logging is actually on.
        for t in multi_region:
            name = t["Name"]
            try:
                status = ct.get_trail_status(Name=t.get("TrailARN", name))
            except Exception:  # noqa: BLE001 - treat status lookup failure as not-logging
                status = {}
            if status.get("IsLogging"):
                return [self.passed(name, message="Multi-region trail is logging.", trail=name)]
        return [self.failed(resource, message="Multi-region trail(s) exist but are not logging.")]

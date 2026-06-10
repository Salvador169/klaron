"""Render a ScanResult as machine-readable JSON (free tier, for CI pipelines)."""

from __future__ import annotations

import json
from datetime import datetime, timezone

from klaron.engine import ScanResult


def to_dict(result: ScanResult) -> dict:
    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "account_id": result.account_id,
        "regions": result.regions,
        "findings": [
            {
                "check_id": f.check_id,
                "status": f.status.value,
                "resource": f.resource,
                "region": f.region,
                "message": f.message,
                "evidence": f.evidence,
            }
            for f in result.findings
        ],
        "frameworks": {
            slug: [
                {
                    "control_id": c.control_id,
                    "title": c.title,
                    "source": c.source,
                    "status": c.status.value,
                    "assessed": c.assessed,
                    "mapped_checks": c.mapped_checks,
                }
                for c in controls
            ]
            for slug, controls in result.frameworks.items()
        },
    }


def render(result: ScanResult) -> str:
    return json.dumps(to_dict(result), indent=2)

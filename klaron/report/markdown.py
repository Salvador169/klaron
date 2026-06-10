"""Render a ScanResult as a Markdown compliance gap report (free tier)."""

from __future__ import annotations

from datetime import datetime, timezone

from klaron.checks.base import REGISTRY, Status
from klaron.engine import ControlResult, ScanResult
from klaron.frameworks.loader import load_framework

_STATUS_ICON = {
    Status.PASS: "✅",
    Status.FAIL: "❌",
    Status.ERROR: "⚠️",
    Status.NOT_APPLICABLE: "➖",
}


def _summary_line(controls: list[ControlResult]) -> str:
    assessed = [c for c in controls if c.assessed]
    passed = sum(1 for c in assessed if c.status == Status.PASS)
    failed = sum(1 for c in assessed if c.status in (Status.FAIL, Status.ERROR))
    not_assessed = len(controls) - len(assessed)
    return (
        f"**{passed}/{len(assessed)} assessed controls passing** · "
        f"{failed} gap(s) · {not_assessed} control(s) not assessed by Klaron"
    )


def render(result: ScanResult) -> str:
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    lines: list[str] = [
        "# Klaron Compliance Report",
        "",
        f"- **Account:** `{result.account_id}`",
        f"- **Regions:** {', '.join(result.regions)}",
        f"- **Generated:** {now}",
        f"- **Frameworks:** {', '.join(load_framework(s).name for s in result.frameworks)}",
        "",
    ]

    for slug, controls in result.frameworks.items():
        fw = load_framework(slug)
        lines += [f"## {fw.name} ({fw.version})", "", _summary_line(controls), ""]

        for c in controls:
            icon = _STATUS_ICON[c.status]
            lines.append(f"### {icon} {c.control_id} — {c.title}")
            if c.source:
                lines.append(f"_{c.source}_")
            lines.append("")

            if not c.assessed:
                lines += ["> Not assessed by Klaron (no checks mapped yet).", ""]
                continue

            for f in c.findings:
                check = REGISTRY.get(f.check_id)
                title = check.title if check else f.check_id
                fi = _STATUS_ICON[f.status]
                scope = f.region if f.region != "global" else ""
                loc = f" `{scope}`" if scope else ""
                lines.append(f"- {fi} **{title}** — `{f.resource}`{loc}: {f.message}".rstrip())
            lines.append("")

    return "\n".join(lines).rstrip() + "\n"

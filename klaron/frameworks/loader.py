"""Load and validate framework mapping YAML files."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

import yaml

_FRAMEWORK_DIR = Path(__file__).parent

# Slug -> filename. Add new frameworks here.
FRAMEWORKS: dict[str, str] = {
    "nis2": "nis2.yaml",
    "iso27001": "iso27001.yaml",
}

# Frameworks that require a paid license to render in reports. Mappings are still
# open; only the report output is gated (see klaron.licensing).
PAID_FRAMEWORKS = {"iso27001"}


@dataclass
class Control:
    id: str
    title: str
    source: str
    checks: list[str]


@dataclass
class Framework:
    slug: str
    name: str
    version: str
    controls: list[Control]

    @property
    def mapped_check_ids(self) -> set[str]:
        return {cid for c in self.controls for cid in c.checks}


def load_framework(slug: str) -> Framework:
    slug = slug.lower()
    if slug not in FRAMEWORKS:
        raise KeyError(f"unknown framework {slug!r}; known: {', '.join(FRAMEWORKS)}")
    data = yaml.safe_load((_FRAMEWORK_DIR / FRAMEWORKS[slug]).read_text())
    controls = [
        Control(
            id=c["id"],
            title=c["title"],
            source=c.get("source", ""),
            checks=list(c.get("checks") or []),
        )
        for c in data.get("controls", [])
    ]
    return Framework(slug=slug, name=data["framework"], version=data.get("version", ""), controls=controls)


def validate_mappings(known_check_ids: set[str]) -> list[str]:
    """Return a list of human-readable problems (dangling check references)."""
    problems: list[str] = []
    for slug in FRAMEWORKS:
        fw = load_framework(slug)
        for control in fw.controls:
            for cid in control.checks:
                if cid not in known_check_ids:
                    problems.append(f"{fw.name} {control.id} references unknown check {cid!r}")
    return problems

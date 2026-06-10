"""Feature gating for paid Klaron features.

Phase 0 keeps this deliberately trivial: a feature is unlocked if a license key
is present (env var or ``~/.klaron/license``). The *mechanism* (offline signed
key vs. online activation) is an open question in PLAN.md §8; this module is the
single choke point so swapping it later touches one file.
"""

from __future__ import annotations

import os
from pathlib import Path

# Features that require a paid license.
PAID_FEATURES = {"pdf_report", "iso27001_report", "multi_account", "scheduled_scan"}

_LICENSE_FILE = Path.home() / ".klaron" / "license"


def _license_present() -> bool:
    if os.environ.get("KLARON_LICENSE_KEY"):
        return True
    return _LICENSE_FILE.is_file() and bool(_LICENSE_FILE.read_text().strip())


def is_enabled(feature: str) -> bool:
    """True if ``feature`` is available to the current user."""
    if feature not in PAID_FEATURES:
        return True  # free feature
    return _license_present()


class FeatureLocked(Exception):
    """Raised when a paid feature is used without a license."""

    def __init__(self, feature: str):
        self.feature = feature
        super().__init__(
            f"'{feature}' is a Klaron Pro feature. Set KLARON_LICENSE_KEY or see https://klaron.dev/pro"
        )


def require(feature: str) -> None:
    if not is_enabled(feature):
        raise FeatureLocked(feature)

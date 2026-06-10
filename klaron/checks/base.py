"""Core domain model: Finding, Check, the check registry, and ScanContext.

A *Check* is a single testable assertion about AWS state. Running it against an
account yields one or more *Findings* (one per resource, or one for an
account-level setting). Checks register themselves via the ``@register``
decorator so the CLI and engine can discover them without importing each module
by hand.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from enum import Enum
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from klaron.aws.context import ScanContext


class Status(str, Enum):
    """Outcome of evaluating a Check against a single resource."""

    PASS = "PASS"
    FAIL = "FAIL"
    ERROR = "ERROR"  # the check could not run (permissions, API error)
    NOT_APPLICABLE = "NOT_APPLICABLE"  # no resources of this type exist


@dataclass
class Finding:
    """The result of a Check against one resource (or account-level setting)."""

    check_id: str
    status: Status
    resource: str  # resource id/name, or the account/region for account-level checks
    region: str = "global"
    evidence: dict = field(default_factory=dict)  # raw facts that justify the status
    message: str = ""  # short human-readable explanation


class Check(ABC):
    """Base class for all compliance checks.

    Subclasses set the class attributes below and implement :meth:`run`.
    ``scope`` controls how the engine schedules the check:

    * ``"global"``   — run once (e.g. IAM, S3 bucket listing).
    * ``"regional"`` — run once per target region.
    """

    id: str
    title: str
    service: str
    severity: str = "medium"  # one of: low | medium | high | critical
    scope: str = "global"

    @abstractmethod
    def run(self, ctx: "ScanContext") -> list[Finding]:  # pragma: no cover - interface
        ...

    # --- small helpers so check code stays terse -------------------------
    def passed(self, resource: str, *, region: str = "global", message: str = "", **evidence) -> Finding:
        return Finding(self.id, Status.PASS, resource, region, evidence, message)

    def failed(self, resource: str, *, region: str = "global", message: str = "", **evidence) -> Finding:
        return Finding(self.id, Status.FAIL, resource, region, evidence, message)

    def not_applicable(self, resource: str = "-", *, region: str = "global", message: str = "") -> Finding:
        return Finding(self.id, Status.NOT_APPLICABLE, resource, region, {}, message)


# --- registry -----------------------------------------------------------------

REGISTRY: dict[str, Check] = {}


def register(cls: type[Check]) -> type[Check]:
    """Class decorator that instantiates a Check and adds it to the registry."""
    instance = cls()
    if not getattr(instance, "id", None):
        raise ValueError(f"{cls.__name__} must define a non-empty `id`")
    if instance.id in REGISTRY:
        raise ValueError(f"duplicate check id: {instance.id!r}")
    REGISTRY[instance.id] = instance
    return cls


def all_checks() -> list[Check]:
    """Import check modules (triggering registration) and return every Check."""
    # Imported here to avoid import cycles and to force module side effects.
    from klaron.checks import cloudtrail, ec2, iam, s3  # noqa: F401

    return list(REGISTRY.values())

"""ScanContext — owns the boto3 session and hands out cached clients.

Checks never construct sessions or resolve credentials themselves; they receive
a ScanContext and call ``ctx.client("s3")``. This keeps credential handling in
one place and makes checks trivial to unit-test (point boto3 at moto).
"""

from __future__ import annotations

from dataclasses import dataclass, field

import boto3
from botocore.config import Config

# Conservative retry/timeout config so a slow account doesn't hang a scan.
_BOTO_CONFIG = Config(retries={"max_attempts": 3, "mode": "standard"})


@dataclass
class ScanContext:
    session: boto3.session.Session
    regions: list[str]
    account_id: str = "unknown"
    _clients: dict[tuple[str, str], object] = field(default_factory=dict, repr=False)

    def client(self, service: str, region: str | None = None):
        """Return a cached boto3 client for ``service`` in ``region``.

        Global services (IAM, S3 control plane) ignore ``region``; passing one
        is harmless. Regional checks pass the region they are scanning.
        """
        region = region or self.regions[0]
        key = (service, region)
        if key not in self._clients:
            self._clients[key] = self.session.client(
                service, region_name=region, config=_BOTO_CONFIG
            )
        return self._clients[key]

    @classmethod
    def build(
        cls,
        *,
        profile: str | None = None,
        regions: list[str] | None = None,
    ) -> "ScanContext":
        """Construct a ScanContext from the ambient AWS credentials.

        Region resolution: explicit ``regions`` → session default → us-east-1.
        Account id is resolved via STS; failures are non-fatal (reports still
        render, they just label the account "unknown").
        """
        session = boto3.session.Session(profile_name=profile)
        resolved = regions or ([session.region_name] if session.region_name else ["us-east-1"])

        account_id = "unknown"
        try:
            account_id = session.client("sts", config=_BOTO_CONFIG).get_caller_identity()["Account"]
        except Exception:  # noqa: BLE001 - identity is best-effort metadata
            pass

        return cls(session=session, regions=resolved, account_id=account_id)

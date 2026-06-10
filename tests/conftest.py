"""Shared test fixtures. Every test runs against moto-mocked AWS — no live calls."""

from __future__ import annotations

import boto3
import pytest
from moto import mock_aws

from klaron.aws.context import ScanContext

REGION = "eu-west-1"


@pytest.fixture(autouse=True)
def aws_credentials(monkeypatch):
    """Ensure boto3 never reaches real AWS even if the host has credentials."""
    for var in ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN", "AWS_PROFILE"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "testing")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "testing")
    monkeypatch.setenv("AWS_DEFAULT_REGION", REGION)


@pytest.fixture
def ctx():
    """A ScanContext wired to a fresh moto-mocked account."""
    with mock_aws():
        session = boto3.session.Session(region_name=REGION)
        yield ScanContext(session=session, regions=[REGION], account_id="123456789012")

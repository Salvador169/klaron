from klaron.checks.base import Status
from klaron.engine import scan
from klaron.frameworks.loader import validate_mappings
from klaron.checks.base import all_checks


def test_mappings_reference_only_known_checks():
    known = {c.id for c in all_checks()}
    assert validate_mappings(known) == []


def test_scan_produces_nis2_controls(ctx):
    result = scan(ctx, ["nis2"])
    assert "nis2" in result.frameworks
    # Fresh account: root MFA / password policy etc. should surface as gaps.
    gaps = result.gaps("nis2")
    assert gaps, "expected at least one NIS2 gap on an empty account"


def test_control_rollup_unassessed_is_not_applicable(ctx):
    result = scan(ctx, ["nis2"])
    by_id = {c.control_id: c for c in result.frameworks["nis2"]}
    # art21.2.e has no checks mapped → not assessed.
    assert by_id["art21.2.e"].status == Status.NOT_APPLICABLE
    assert by_id["art21.2.e"].assessed is False

from secops_tracker.models import Finding
from secops_tracker.prioritise import assign_priority

POLICY = {"epss_threshold": 0.10, "sla_days": {"P1": 7, "P2": 14, "P3": 30, "P4": 90}}


def make(**overrides):
    base = {"service": "web", "owner": "priya", "criticality": "high", "internet_facing": True,
                "cve_id": "CVE-2024-0001", "package": "openssl", "installed_version": "1.0",
                "fixed_version": "1.1", "severity": "HIGH"}
    return Finding(**{**base, **overrides})


def test_kev_on_internet_facing_is_p1():
    assert assign_priority(make(), True, 0.0, POLICY)[0] == "P1"


def test_kev_on_internal_low_service_is_p2():
    f = make(internet_facing=False, criticality="medium")
    assert assign_priority(f, True, 0.0, POLICY)[0] == "P2"


def test_high_epss_on_exposed_service_is_p2():
    assert assign_priority(make(), False, 0.5, POLICY)[0] == "P2"


def test_high_severity_with_fix_is_p3():
    f = make(internet_facing=False, criticality="medium")
    assert assign_priority(f, False, 0.01, POLICY)[0] == "P3"


def test_no_fix_low_evidence_is_p4():
    f = make(internet_facing=False, criticality="medium", fixed_version=None, severity="MEDIUM")
    assert assign_priority(f, False, 0.01, POLICY)[0] == "P4"
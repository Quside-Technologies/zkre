import pytest

from salus_baseline import assess_boot


GOOD = "PASS: test attestation\nGuest VM requested shutdown\n"


def test_boot_smoke_is_not_remote_verification():
    report = assess_boot(GOOD, 0)
    assert report["boot_smoke_passed"]
    assert report["independent_remote_verification"] == "not_performed"
    assert not report["zkae_integrated"]


def test_missing_iommu_is_reported_without_claiming_device_isolation():
    report = assess_boot("No IOMMU found!\n" + GOOD, 0)
    assert report["boot_smoke_passed"]
    assert report["iommu_unavailable"]
    assert not report["device_assignment_isolation_validated"]


@pytest.mark.parametrize("log,code,timeout", [
    ("Guest VM requested shutdown\n", 0, False),
    ("PASS: test attestation\n", 0, False),
    (GOOD + "FAIL: memory isolation\n", 0, False),
    (GOOD + "panicked at invalid access\n", 0, False),
    (GOOD, 1, False),
    (GOOD, 0, True),
])
def test_smoke_rejects_incomplete_or_failed_boot(log, code, timeout):
    assert not assess_boot(log, code, timeout)["boot_smoke_passed"]

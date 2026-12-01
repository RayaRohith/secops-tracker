from datetime import date

from secops_tracker.sla import sla_status

DUE = date(2026, 12, 8)


def test_on_track():
    assert sla_status(DUE, date(2026, 12, 1), False, None, 2) == ("On track", 7)


def test_at_risk_two_days_left():
    assert sla_status(DUE, date(2026, 12, 6), False, None, 2) == ("At risk", 2)


def test_breached_three_days_over():
    assert sla_status(DUE, date(2026, 12, 11), False, None, 2) == ("Breached", 3)


def test_closed_on_time_is_met():
    assert sla_status(DUE, date(2026, 12, 20), True, date(2026, 12, 5), 2) == ("Met", 0)


def test_closed_late_is_missed():
    assert sla_status(DUE, date(2026, 12, 20), True, date(2026, 12, 10), 2) == ("Missed", 2)
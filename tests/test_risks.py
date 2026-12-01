from secops_tracker.risks import assess, current_likelihood, rating

RISK = {"id": "R-T", "title": "Test", "risk_owner": "Owner",
        "inherent": {"likelihood": 5, "impact": 5}, "target": {"likelihood": 2}}


def test_rating_bands():
    assert (rating(25), rating(12), rating(6), rating(2)) == ("Critical", "High", "Medium", "Low")


def test_breached_fixes_keep_inherent_likelihood():
    assert current_likelihood(5, 2, open_actions=3, breached=1) == 5


def test_open_fixes_reduce_likelihood_by_one():
    assert current_likelihood(5, 2, open_actions=3, breached=0) == 4


def test_all_fixed_reaches_target():
    assert current_likelihood(5, 2, open_actions=0, breached=0) == 2


def test_above_appetite_flag():
    assert assess(RISK, open_actions=2, breached=1, appetite=9)["above_appetite"] is True
    assert assess(RISK, open_actions=0, breached=0, appetite=9)["above_appetite"] is True  # 2 x 5 = 10
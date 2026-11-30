import pytest

from app.agent.decision.state import compute_state_hash
from app.agent.evaluation.confidence import normalize_weights, score_confidence
from app.agent.evaluation.deviation import ResponseProfile, compute_deviation, information_gain
from app.agent.evaluation.reward import RewardComponents, RewardWeights, compute_reward


def test_reward_bounds_and_components():
    w = RewardWeights()
    best, _ = compute_reward(RewardComponents(1, 1, 1, 1, 0, 0), w)
    assert best == pytest.approx(1.0)
    worst, comps = compute_reward(RewardComponents(0, 0, 0, 0, 1, 1), w)
    assert worst == pytest.approx(-(w.cost + w.risk) / (w.novelty + w.coverage + w.information + w.finding))
    clamped, comps = compute_reward(RewardComponents(5, -1, 0, 0, 0, 0), w)
    assert comps["novelty"] == 1.0 and comps["coverage_gain"] == 0.0


def test_reward_weights_configurable():
    w = RewardWeights.from_dict({"novelty": 0, "finding": 1, "bogus": 3})
    r, _ = compute_reward(RewardComponents(novelty=1), w)
    assert r == 0.0


def test_confidence_formula_and_status():
    c = score_confidence(1, 1, 1)
    assert c.value == pytest.approx(1.0) and c.status == "verified"
    c = score_confidence(1, 1, 0.5)
    assert c.status == "likely" and c.components["R"] == 0.5
    c = score_confidence(0.3, 0.3, 0)
    assert c.status == "suspected"
    capped = score_confidence(1, 1, 1, cap_status="likely")
    assert capped.status == "likely"
    w = normalize_weights({"alpha": 2, "beta": 1, "gamma": 1})
    assert sum(w.values()) == pytest.approx(1.0) and w["alpha"] == pytest.approx(0.5)


def test_deviation_detects_sql_error_and_ignores_identical():
    base = ResponseProfile.build(200, {"content-type": "text/html"}, "<html><body><p>ok</p></body></html>")
    same = compute_deviation(base, base)
    assert same.score == 0.0
    err = ResponseProfile.build(500, {"content-type": "text/html"},
                                "<html><body><pre>sqlite3.OperationalError: unrecognized token</pre></body></html>")
    d = compute_deviation(base, err)
    assert d.score > 0.4
    assert "sqlite" in d.new_errors
    assert d.components["status"] == 1.0


def test_information_gain_approximation():
    assert information_gain({"endpoints": 2}, {"endpoints": 4}) == pytest.approx(0.5)
    assert information_gain({"endpoints": 4}, {"endpoints": 4}) == 0.0
    assert information_gain({}, {"endpoints": 0}) == 0.0


def test_state_hash_stable_and_sensitive():
    a = compute_state_hash("http://h/p?x=1", ["f1", "f2"], ["/a", "/b"], False)
    b = compute_state_hash("http://h/p?y=2", ["f2", "f1"], ["/b", "/a"], False)
    assert a == b  # same path / forms / links / auth
    assert a != compute_state_hash("http://h/p", ["f1"], ["/a", "/b"], False)
    assert a != compute_state_hash("http://h/p", ["f1", "f2"], ["/a", "/b"], True)

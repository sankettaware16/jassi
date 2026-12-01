from datetime import datetime, timedelta, timezone

import pytest

from app.iocs.scoring import score_ioc, severity_for
from app.settings_store import DEFAULTS

NOW = datetime(2026, 11, 28, tzinfo=timezone.utc)


def s(rel="A", conf=100, age_days=0, cats=(), conn="x"):
    return {"reliability": rel, "confidence": conf, "last_seen": NOW - timedelta(days=age_days),
            "categories": list(cats), "connector": conn}


def test_single_source_base():
    score, sev, bd = score_ioc("ip", [s("B", 80)], DEFAULTS, NOW)
    assert bd["base"] == pytest.approx(60.0)
    assert bd["corroboration"] == 0 and bd["category"] == 0
    assert score == 60 and sev == "medium"
    assert bd["sources"][0] == {"connector": "x", "weight": 0.75, "confidence": 0.8,
                                "recency": 1.0, "evidence": 0.6}


def test_noisy_or_and_corroboration():
    score, sev, bd = score_ioc("ip", [s("B", 80, conn="a"), s("C", 50, conn="b")], DEFAULTS, NOW)
    assert bd["base"] == pytest.approx(100 * (1 - 0.4 * 0.7), abs=0.05)
    assert bd["corroboration"] == 4
    assert score == round(72 + 4)


def test_corroboration_capped():
    sightings = [s("E", 10, conn=f"c{i}") for i in range(10)]
    _, _, bd = score_ioc("ip", sightings, DEFAULTS, NOW)
    assert bd["corroboration"] == 12


def test_recency_decay_half_life():
    _, _, fresh = score_ioc("ip", [s("A", 100)], DEFAULTS, NOW)
    _, _, old = score_ioc("ip", [s("A", 100, age_days=7)], DEFAULTS, NOW)
    assert old["sources"][0]["recency"] == pytest.approx(0.5)
    assert old["base"] == pytest.approx(fresh["base"] / 2, abs=0.1)
    _, _, dom = score_ioc("domain", [s("A", 100, age_days=7)], DEFAULTS, NOW)
    assert dom["sources"][0]["recency"] > 0.8


def test_category_bonus_max_and_penalty():
    score_c2, _, bd = score_ioc("ip", [s("B", 80, cats=["c2", "scanner"])], DEFAULTS, NOW)
    assert bd["category"] == 15 and score_c2 == 75
    score_tor, _, bd = score_ioc("ip", [s("B", 80, cats=["anonymizer"])], DEFAULTS, NOW)
    assert bd["category"] == -10 and score_tor == 50


def test_clamp_and_critical():
    sightings = [s("A", 100, cats=["c2"], conn=f"c{i}") for i in range(5)]
    score, sev, _ = score_ioc("ip", sightings, DEFAULTS, NOW)
    assert score == 100 and sev == "critical"
    score, sev, _ = score_ioc("ip", [], DEFAULTS, NOW)
    assert score == 0 and sev == "info"


def test_severity_thresholds():
    th = DEFAULTS["severity_thresholds"]
    assert [severity_for(x, th) for x in (85, 84, 70, 45, 44, 20, 19)] == [
        "critical", "high", "high", "medium", "low", "low", "info"]


def test_naive_datetime_treated_as_utc():
    sg = s("A", 100)
    sg["last_seen"] = sg["last_seen"].replace(tzinfo=None)
    assert score_ioc("ip", [sg], DEFAULTS, NOW)[0] == 90

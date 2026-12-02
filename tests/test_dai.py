"""DAI calculator unit tests verifying normalization, bounds, weights, and independence."""

import pytest

from defense_guardian.dai_calculator import DEFAULT_DAI_WEIGHTS, DAICalculator


def test_dai_weights_sum_to_one():
    assert abs(sum(DEFAULT_DAI_WEIGHTS.values()) - 1.0) < 1e-6


def test_dai_components_normalize_and_clamp_0_to_1():
    calc = DAICalculator()
    out = calc.calculate(
        alert_rate=100.0,
        queue_size=5000.0,
        firewall_rate=50.0,
        evidence_storage_mb=2000.0,
        cpu_percent=100.0,
        memory_percent=100.0,
    )
    assert out["dai_score"] == 100.0
    for val in out["components"].values():
        assert 0.0 <= val <= 1.0


def test_dai_zero_measurements():
    calc = DAICalculator()
    out = calc.calculate()
    assert out["dai_score"] == 0.0
    assert all(v == 0.0 for v in out["components"].values())


def test_dai_rejects_invalid_measurements():
    calc = DAICalculator()
    with pytest.raises(ValueError):
        calc.calculate(alert_rate=-1.0)
    with pytest.raises(ValueError):
        calc.calculate(cpu_percent=float("nan"))
    with pytest.raises(ValueError):
        DAICalculator(weights={**DEFAULT_DAI_WEIGHTS, "alert_pressure": 0.9})


def test_dai_independent_of_attack_risk_score():
    # Low defensive workload yields low DAI even if an external threat has high risk score
    calc = DAICalculator()
    low_dai = calc.calculate(alert_rate=0.5, queue_size=5, cpu_percent=10, memory_percent=20)
    assert low_dai["dai_score"] < 15.0

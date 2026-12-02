"""Adaptive mitigation and firewall safety tests."""

import time

from detection.models import ThreatEvent
from mitigation.firewall_manager import FirewallManager
from mitigation.mitigation_engine import MitigationEngine


def _make_threat(ip: str | None, risk: float = 85.0, confidence: float = 0.92) -> ThreatEvent:
    return ThreatEvent(
        event_id="evt-mit-test",
        timestamp="2026-11-30T00:00:00Z",
        attack_type="TCP_SYN_FLOOD_SUSPECTED",
        confidence=confidence,
        risk_score=risk,
        risk_level="CRITICAL" if risk >= 75 else "HIGH",
        source_ip=ip,
        protocol="TCP",
        pps=250.0,
        status="CONFIRMED_ATTACK" if risk >= 75 else "SUSPICIOUS",
        explanation="Synthetic flood test",
        simulation_mode=True,
    )


def test_dry_run_records_without_modifying_real_firewall():
    engine = MitigationEngine(firewall_mode="dry_run")
    res = engine.firewall.add_temporary_block("198.51.100.42", ttl_seconds=60)
    assert res["success"] is True
    assert res["mode"] == "dry_run"
    assert len(engine.firewall.query_rules()["active_blocks"]) == 1


def test_private_loopback_and_invalid_ips_rejected():
    engine = MitigationEngine(firewall_mode="dry_run")
    for bad_ip in ("127.0.0.1", "::1", "192.168.1.10", "10.0.0.5", "not-an-ip"):
        res = engine.firewall.add_temporary_block(bad_ip)
        assert res["success"] is False
        assert res["action"] == "REJECTED"


def test_duplicate_mitigation_actions_are_deduplicated():
    engine = MitigationEngine(firewall_mode="dry_run")
    guardian_status = {"guardian_state": "NORMAL", "dai_score": 10.0}
    threat = _make_threat("198.51.100.55")

    first = engine.evaluate_and_mitigate(threat, guardian_status)
    second = engine.evaluate_and_mitigate(threat, guardian_status)
    third = engine.evaluate_and_mitigate(threat, guardian_status)

    assert first["action"] == "RATE_LIMIT"
    assert second["action"] == "TEMPORARY_BLOCK"
    assert third["result"] == "DEDUPLICATED"


def test_ttl_expiry_removes_expired_blocks():
    engine = MitigationEngine(firewall_mode="dry_run")
    now = time.time()
    engine.blocklist.add_or_extend("198.51.100.88", ttl_seconds=5, reason="test", now=now)
    assert engine.blocklist.is_blocked("198.51.100.88", now=now + 1) is True
    assert engine.blocklist.is_blocked("198.51.100.88", now=now + 6) is False


def test_failed_live_firewall_action_not_reported_successful(monkeypatch):
    fw = FirewallManager(mode="live", backend="iptables")
    monkeypatch.setattr(fw, "_run_cmd", lambda args: (False, "permission denied"))
    res = fw.add_temporary_block("8.8.8.8", ttl_seconds=60)
    assert res["success"] is False
    assert res["action"] == "FAILED"

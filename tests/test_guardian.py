from defense_guardian.defense_amplification import calculate_dai
from defense_guardian.guardian_engine import GuardianEngine


def test_normal_dai():
    engine = GuardianEngine()
    assert engine.compute_dai(0, 0, 0, 0, 0) == 0
    assert engine.compute_dai(1, 0, 0, 0, 0) == 25
    assert engine.compute_dai(0, 0, 0, 1, 0) == 10
    assert engine.compute_dai(0, 0, 0, 0, 1) == 25
    assert engine.determine_mode(44.99) == "NORMAL"


def test_maximum_dai():
    engine = GuardianEngine()
    assert engine.compute_dai(1, 1, 1, 1, 1) == 100
    assert engine.determine_mode(45) == "DEGRADED"
    assert engine.determine_mode(75) == "EMERGENCY"


def test_guardian_records_events():

    engine = GuardianEngine()

    engine.record_event("alert", "192.0.2.10")
    engine.record_event("firewall_change", "192.0.2.10")
    engine.record_event("pcap_job", "192.0.2.10")
    result = engine.get_status()

    assert result["event_counts"]["alerts"] == 1
    assert result["event_counts"]["firewall_changes"] == 1
    assert result["event_counts"]["pcap_jobs"] == 1


def test_emergency_restricts_expensive_actions():

    engine = GuardianEngine()

    for i in range(100):

        ip = f"198.51.100.{i + 1}"

        engine.record_event("alert", ip)
        engine.record_event("firewall_change", ip)
        engine.record_event("pcap_job", ip)

    result = engine.get_status()

    assert result["mode"] == "EMERGENCY"
    assert result["defense_budget"]["allow_pcap_capture"] is False
    assert result["defense_budget"]["allow_deep_inspection"] is False
    assert engine.authorize_action("firewall") is False
    assert engine.authorize_action("pcap") is False


def test_invalid_dai_input():

    try:
        calculate_dai(
            2, 0, 0, 0, 0
        )
    except ValueError:
        return

    assert False, "Invalid input should raise ValueError"

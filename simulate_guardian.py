import json

from defense_guardian.guardian_engine import GuardianEngine


def main() -> None:
    guardian = GuardianEngine()

    print("Initial guardian status:")
    print(json.dumps(guardian.get_status(), indent=2))

    for index in range(60):
        source_ip = f"192.0.2.{index + 1}"
        guardian.record_event("alert", source_ip)
        guardian.record_event("firewall_change", source_ip)
        guardian.record_event("pcap_job", source_ip)

    print("\nGuardian status after 60 simulated flood events:")
    print(json.dumps(guardian.get_status(), indent=2))


if __name__ == "__main__":
    main()

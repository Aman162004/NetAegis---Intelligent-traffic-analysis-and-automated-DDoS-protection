"""Explicitly authorized, disposable namespace checks using ordinary bounded traffic.

Invoke via run_validation.sh --isolated-network after operator authorization.
"""
from __future__ import annotations

import argparse
from collections import Counter
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import threading
import time

from fastapi.testclient import TestClient

from validation.common import ARTIFACTS, settings_for, write_json

SERVER = "10.203.254.1"
CLIENT = "10.203.254.2"
LINK = "nae-protected"
PEER = "nae-source"
TCP_PROTECTED = 18081
TCP_CONTROL = 18082
UDP_TEST = 18083


def ip(*args, check=True):
    return subprocess.run(["ip", *args], text=True, capture_output=True, check=check, timeout=4)


def isolated_links() -> set[str]:
    return {row["ifname"] for row in json.loads(ip("-j", "link", "show").stdout)}


def assert_no_default_route() -> None:
    for family in ("-4", "-6"):
        routes = json.loads(ip(family, "-j", "route", "show", "table", "main").stdout)
        assert all(row.get("dst") != "default" for row in routes), routes


def client_worker() -> None:
    assert isolated_links() == {"lo"}
    print("ready", flush=True)
    for line in sys.stdin:
        try:
            command = json.loads(line)
            protocol = command["protocol"]
            assert_no_default_route()
            if protocol == "tcp":
                port = int(command["port"])
                if port not in (TCP_PROTECTED, TCP_CONTROL):
                    raise ValueError("Unexpected test port")
                with socket.create_connection((SERVER, port), timeout=0.6) as connection:
                    connection.sendall(b"netlab")
                    result = connection.recv(16) == b"netlab"
            elif protocol == "udp":
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as connection:
                    connection.settimeout(0.6)
                    connection.sendto(b"netlab", (SERVER, UDP_TEST))
                    result = connection.recv(16) == b"netlab"
            elif protocol == "icmp":
                result = subprocess.run(
                    ["ping", "-n", "-c", "1", "-W", "1", SERVER],
                    capture_output=True, timeout=2, check=False,
                ).returncode == 0
            else:
                raise ValueError("Unexpected protocol")
            print(json.dumps({"ok": result}), flush=True)
        except OSError as error:
            print(json.dumps({"ok": False, "error": type(error).__name__}), flush=True)


def echo(listener: socket.socket, stop: threading.Event, datagram: bool = False) -> None:
    while not stop.is_set():
        try:
            if datagram:
                payload, sender = listener.recvfrom(64)
                listener.sendto(payload, sender)
            else:
                connection, _ = listener.accept()
                with connection:
                    connection.settimeout(1)
                    connection.sendall(connection.recv(64))
        except TimeoutError:
            continue


def listen(port: int, stop: threading.Event, datagram: bool = False):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM if datagram else socket.SOCK_STREAM)
    sock.bind((SERVER, port))
    if not datagram:
        sock.listen(4)
    sock.settimeout(0.2)
    thread = threading.Thread(target=echo, args=(sock, stop, datagram), daemon=True)
    thread.start()
    return sock, thread


def capture_ipv4_frames(reader, finished, counts):
    while not finished.is_set():
        try:
            packet, _ = reader.recvfrom(2048)
        except TimeoutError:
            continue
        if len(packet) < 34 or packet[12:14] != b"\x08\x00":
            continue
        protocol = {6: "TCP", 17: "UDP", 1: "ICMP"}.get(packet[23], "OTHER")
        counts[protocol] += 1


def firewall(*args, tool="iptables"):
    return subprocess.run([tool, *args], text=True, capture_output=True, timeout=4, check=False)


def test_kernel_rules(send, runtime) -> dict:
    # Verify the production validator maintains its private-range protection.
    allowed, reason, _ = runtime.mitigation.validator.validate_ip(CLIENT)
    live_adapter_target_protected = not allowed
    assert live_adapter_target_protected
    probe = firewall("-S")
    unavailable = {
        "status": "BLOCKED", "facility": "namespace iptables",
        "application_live_enforcement": "BLOCKED", "application_reason": reason,
    }
    if probe.returncode:
        return unavailable | {"reason": probe.stderr.strip() or "Could not inspect namespace filter table"}
    assert send("tcp", TCP_PROTECTED)["ok"]
    assert send("tcp", TCP_CONTROL)["ok"]
    before = probe.stdout
    rule = ["INPUT", "-i", LINK, "-s", CLIENT, "-d", SERVER, "-p", "tcp", "--dport",
            str(TCP_PROTECTED), "-j", "DROP"]
    add = firewall("-I", *rule)
    if add.returncode:
        return unavailable | {"reason": add.stderr.strip() or "Kernel refused isolated rule"}
    try:
        present = firewall("-C", *rule).returncode == 0
        decision = time.monotonic()
        selected = send("tcp", TCP_PROTECTED)
        restriction_observation_ms = (time.monotonic() - decision) * 1000
        unrelated = send("tcp", TCP_CONTROL)
    finally:
        deleted = firewall("-D", *rule).returncode == 0
    restored = send("tcp", TCP_PROTECTED)
    clean = firewall("-S").stdout == before
    passed = present and not selected["ok"] and unrelated["ok"] and deleted and restored["ok"] and clean
    ipset = firewall("list", "-name", tool="ipset")
    ipset_result = {"status": "BLOCKED", "detail": ipset.stderr.strip()}
    if ipset.returncode == 0:
        created = firewall("create", "nae_validation", "hash:ip", "family", "inet", tool="ipset")
        if created.returncode == 0:
            try:
                add_member = firewall("add", "nae_validation", CLIENT, tool="ipset").returncode == 0
                member = firewall("test", "nae_validation", CLIENT, tool="ipset").returncode == 0
            finally:
                removed = firewall("destroy", "nae_validation", tool="ipset").returncode == 0
            ipset_result = {"status": "PASS" if add_member and member and removed else "FAIL",
                            "membership_verified": member, "removed": removed}
        else:
            ipset_result["detail"] = created.stderr.strip()
    return {
        "status": "PASS" if passed else "FAIL", "facility": "namespace kernel rule",
        "rule_present": present, "selected_connection": selected, "control_connection": unrelated,
        "restored_connection": restored, "rule_removed": deleted, "filter_configuration_restored": clean,
        "restriction_observation_ms_includes_client_timeout": restriction_observation_ms,
        "application_live_enforcement": "BLOCKED", "application_reason": reason, "ipset": ipset_result,
    }


def run(output: Path, parent_namespace: str) -> None:
    evidence = {"capture": {"status": "BLOCKED"}, "enforcement": {"status": "BLOCKED"}}
    start = time.monotonic()
    try:
        namespace = os.readlink("/proc/self/ns/net")
        assert namespace != parent_namespace, "Current namespace matches the launching network namespace"
        assert isolated_links() == {"lo"}, "Expected a fresh namespace with loopback only"
        assert_no_default_route()
        evidence["namespace"] = namespace
        with subprocess.Popen(
            ["unshare", "--net", sys.executable, "-m", "validation.network", "--client"],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True,
        ) as source:
            try:
                assert source.stdout.readline().strip() == "ready", "Client namespace creation failed"
                assert os.readlink(f"/proc/{source.pid}/ns/net") != namespace
                ip("link", "add", LINK, "type", "veth", "peer", "name", PEER)
                ip("link", "set", PEER, "netns", str(source.pid))
                ip("addr", "add", f"{SERVER}/30", "dev", LINK)
                ip("link", "set", LINK, "up")
                ip("link", "set", "lo", "up")
                for args in (("addr", "add", f"{CLIENT}/30", "dev", PEER), ("link", "set", PEER, "up")):
                    subprocess.run(["nsenter", "-t", str(source.pid), "-n", "ip", *args], check=True, timeout=4)
                assert isolated_links() == {"lo", LINK}
                assert_no_default_route()
                evidence["isolation"] = {"links": sorted(isolated_links()), "external_route": False, "subnet": f"{SERVER}/30"}

                def send(protocol, port=None):
                    source.stdin.write(json.dumps({"protocol": protocol, "port": port}) + "\n")
                    source.stdin.flush()
                    return json.loads(source.stdout.readline())

                stop = threading.Event()
                servers = [listen(TCP_PROTECTED, stop), listen(TCP_CONTROL, stop), listen(UDP_TEST, stop, datagram=True)]
                try:
                    with tempfile.TemporaryDirectory(prefix="netaegis-network-") as temp:
                        # Ensure main.py's module-level app also uses temporary paths in this process.
                        os.environ["DATABASE_PATH"] = str(Path(temp) / "module.db")
                        from main import create_app

                        cfg = settings_for(Path(temp), packet_capture_enabled=True, network_interface=LINK)
                        app = create_app(cfg)
                        runtime = app.state.runtime
                        with TestClient(app) as api:
                            deadline = time.monotonic() + 8
                            while runtime.sniffer.mode != "live" and time.monotonic() < deadline:
                                if runtime.sniffer.get_stats()["last_error"]:
                                    break
                                time.sleep(0.05)
                            def link_rx():
                                return json.loads(ip("-j", "-s", "link", "show", "dev", LINK).stdout)[0]["stats64"]["rx"]["packets"]

                            start_rx = link_rx()
                            packets_before = runtime.sniffer.get_stats()["captured_packets"]
                            independent = Counter()
                            finished = threading.Event()
                            with socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3)) as reader:
                                reader.bind((LINK, 0))
                                reader.settimeout(0.15)
                                counter_thread = threading.Thread(target=capture_ipv4_frames, args=(reader, finished, independent))
                                counter_thread.start()
                                try:
                                    responses = {"TCP": send("tcp", TCP_PROTECTED), "UDP": send("udp"), "ICMP": send("icmp")}
                                    time.sleep(1.35)
                                finally:
                                    finished.set()
                                    counter_thread.join(timeout=1)
                            snapshot = api.get("/api/overview").json()
                            stats = runtime.sniffer.get_stats()
                            protocols = {p: snapshot["traffic"].get(p.lower() + "_count", 0) for p in responses}
                            interface_delta = link_rx() - start_rx
                            captured_delta = int(stats["captured_packets"] - packets_before)
                            independent_by_protocol = {protocol: independent[protocol] for protocol in responses}
                            observed = (all(protocols.values()) and captured_delta > 0 and interface_delta > 0
                                        and independent_by_protocol == protocols)
                            evidence["capture"] = {
                                "status": "PASS" if observed and all(item["ok"] for item in responses.values()) else "FAIL",
                                "responses": responses, "independent_ingress_packets": interface_delta,
                                "ingress_counter_scope": "includes link control packets, excludes egress",
                                "captured_ipv4_ingress_plus_egress": captured_delta,
                                "runtime_protocol_counts": protocols,
                                "independent_ethernet_ipv4_ingress_plus_egress": independent_by_protocol,
                                "counts_match": independent_by_protocol == protocols,
                                "queue_drops": stats["dropped_packets"],
                                "capture_mode": stats["mode"], "capture_error": stats["last_error"],
                                "dashboard_data": snapshot["status"], "simulation_mode": snapshot["simulation_mode"],
                            }
                            evidence["enforcement"] = test_kernel_rules(send, runtime)
                        evidence["capture"]["worker_stopped"] = not runtime.sniffer.is_running
                finally:
                    stop.set()
                    for listener, thread in servers:
                        thread.join(timeout=2)
                        listener.close()
            finally:
                source.terminate()
                source.wait(timeout=5)
                if LINK in isolated_links():
                    ip("link", "del", LINK)
                evidence["namespace_links_clean"] = isolated_links() == {"lo"}
    except (AssertionError, OSError, subprocess.SubprocessError, ValueError, KeyError) as error:
        evidence["error"] = str(error)
    finally:
        evidence["elapsed_seconds"] = round(time.monotonic() - start, 3)
        write_json(output / "network_results.json", evidence)
    print(json.dumps(evidence, indent=2))


if __name__ == "__main__":
    cli = argparse.ArgumentParser()
    cli.add_argument("--client", action="store_true")
    cli.add_argument("--parent-namespace")
    cli.add_argument("--output", type=Path, default=ARTIFACTS / "validation")
    args = cli.parse_args()
    if args.client:
        client_worker()
    elif args.parent_namespace:
        run(args.output, args.parent_namespace)
    else:
        cli.error("Invoke in a fresh namespace through the authorized validation command")

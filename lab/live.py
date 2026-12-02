"""Authorized capture or firewall verification using disposable Linux namespaces."""

import argparse
from collections import Counter, deque
from contextlib import ExitStack
import ipaddress
import json
import os
from pathlib import Path
from random import Random
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time

from validation.common import close_validation_logs, settings_for, write_csv, write_json


BRIDGE = "nae-lab"
CLIENT_IFACE = "nae-client"
HTTP_PORT = 18081
UDP_PORT = 18082


def command(*args, check=True, timeout=4):
    return subprocess.run(args, check=check, timeout=timeout, text=True, capture_output=True)


def ip_json(*args, prefix=()):
    return json.loads(command(*prefix, "ip", "-j", *args).stdout)


def choose_subnet(rng):
    used = []
    for route in ip_json("-4", "route", "show", "table", "all"):
        destination = route.get("dst")
        if destination and destination != "default":
            used.append(ipaddress.ip_network(destination, strict=False))
    for interface in ip_json("-4", "addr", "show"):
        used.extend(ipaddress.ip_network(f"{a['local']}/{a['prefixlen']}", strict=False)
                    for a in interface.get("addr_info", []) if a.get("family") == "inet")
    for _ in range(256):
        candidate = ipaddress.ip_network(f"10.{rng.randrange(200, 240)}.{rng.randrange(256)}.{16 * rng.randrange(16)}/28")
        if all(not candidate.overlaps(network) for network in used):
            return candidate
    raise ValueError("No unused subnet found among the isolated lab candidates")


def links(prefix=()):
    return {entry["ifname"] for entry in ip_json("link", "show", prefix=prefix)}


def validate_isolation(expected, subnet, prefix=()):
    actual = links(prefix)
    if actual != expected:
        raise RuntimeError(f"Unexpected namespace links: {actual}")
    for dev in ip_json("link", "show", prefix=prefix):
        if dev.get("master") is not None and dev["master"] != BRIDGE:
            raise RuntimeError("Unexpected bridge membership")
    for family in ("-4", "-6"):
        for route in ip_json(family, "route", "show", "table", "all", prefix=prefix):
            destination = route.get("dst", "default")
            if destination == "default" or route.get("gateway") or route.get("dev") not in expected:
                raise RuntimeError(f"Unexpected route: {route}")
            if family == "-4" and route.get("dev") != "lo":
                if not ipaddress.ip_network(destination, strict=False).subnet_of(subnet):
                    raise RuntimeError(f"IPv4 route leaves the lab subnet: {route}")
    for family, destination in (("-4", "192.0.2.1"), ("-6", "2001:db8::1")):
        if command(*prefix, "ip", family, "route", "get", destination, check=False).returncode == 0:
            raise RuntimeError("A route lookup reached beyond the lab subnet")


def stop_process(child, sig=signal.SIGTERM):
    if child.poll() is None:
        child.send_signal(sig)
        try:
            child.wait(timeout=3)
        except subprocess.TimeoutExpired:
            child.kill()
            child.wait(timeout=3)


def setup(stack, parent, subnet, seed):
    namespace = os.readlink("/proc/self/ns/net")
    if namespace == parent or links() != {"lo"}:
        raise RuntimeError("A new namespace with only loopback is required")
    rng = Random(seed)
    server, *client_addresses = rng.sample(list(subnet.hosts()), 4)
    server = str(server)
    command("ip", "link", "add", BRIDGE, "type", "bridge")
    command("ip", "addr", "add", f"{server}/{subnet.prefixlen}", "dev", BRIDGE)
    command("ip", "link", "set", BRIDGE, "up")
    command("ip", "link", "set", "lo", "up")
    clients, expected = {}, {"lo", BRIDGE}
    for index, address in enumerate(client_addresses):
        child = subprocess.Popen(["unshare", "--net", "sleep", "110"])
        stack.callback(stop_process, child)
        until(lambda: child.poll() is not None or os.readlink(f"/proc/{child.pid}/ns/net") != namespace,
              "Client namespace did not become ready")
        if child.poll() is not None:
            raise RuntimeError("Client namespace exited during setup")
        prefix = ("nsenter", "--target", str(child.pid), "--net", "--")
        if links(prefix) != {"lo"}:
            raise RuntimeError("Client namespace has pre-existing links")
        port, peer = f"nae-port{index}", f"nae-peer{index}"
        command("ip", "link", "add", port, "type", "veth", "peer", "name", peer)
        command("ip", "link", "set", peer, "netns", str(child.pid))
        command("ip", "link", "set", port, "master", BRIDGE)
        command("ip", "link", "set", port, "up")
        command(*prefix, "ip", "link", "set", peer, "name", CLIENT_IFACE)
        command(*prefix, "ip", "addr", "add", f"{address}/{subnet.prefixlen}", "dev", CLIENT_IFACE)
        command(*prefix, "ip", "link", "set", CLIENT_IFACE, "up")
        command(*prefix, "ip", "link", "set", "lo", "up")
        validate_isolation({"lo", CLIENT_IFACE}, subnet, prefix)
        clients[str(address)] = prefix
        expected.add(port)
    validate_isolation(expected, subnet)
    return namespace, expected, server, clients


def until(check, message, timeout=5):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if check():
            return
        time.sleep(.03)
    raise RuntimeError(message)


def serve(address, stack):
    from http.server import BaseHTTPRequestHandler, HTTPServer

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            payload = b"netlab"
            self.send_response(200)
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def log_message(self, *_args):
            pass

    http = HTTPServer((address, HTTP_PORT), Handler)
    http.timeout = .1
    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp.bind((address, UDP_PORT))
    udp.settimeout(.1)
    done = threading.Event()

    def echo():
        while not done.is_set():
            try:
                packet, source = udp.recvfrom(512)
                udp.sendto(packet, source)
            except TimeoutError:
                pass

    def http_worker():
        while not done.is_set():
            http.handle_request()

    workers = [threading.Thread(target=task, daemon=True) for task in (http_worker, echo)]
    for worker in workers:
        worker.start()

    def shutdown():
        done.set()
        for worker in workers:
            worker.join(timeout=1)
        udp.close()
        http.server_close()

    stack.callback(shutdown)


def probe(server, local, protocol, size):
    # This entry point is also used by the client worker. Require the actual lab
    # interface and connected subnet before opening any application socket.
    if links() != {"lo", CLIENT_IFACE}:
        raise RuntimeError("Probe requires a laboratory client namespace")
    addresses = ip_json("-4", "addr", "show", "dev", CLIENT_IFACE)[0]["addr_info"]
    subnet = next(ipaddress.ip_network(f"{a['local']}/{a['prefixlen']}", strict=False)
                  for a in addresses if a["local"] == local)
    if ipaddress.ip_address(server) not in subnet or not subnet.subnet_of(ipaddress.ip_network("10.0.0.0/8")):
        raise RuntimeError("Probe target is outside the laboratory")
    validate_isolation({"lo", CLIENT_IFACE}, subnet)
    if protocol == "icmp":
        return command("ping", "-n", "-c", "1", "-W", "1", "-s", str(size), "-I", local, server,
                       check=False, timeout=2).returncode == 0
    if protocol == "udp":
        payload = b"x" * size
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
            udp.bind((local, 0))
            udp.settimeout(.6)
            udp.connect((server, UDP_PORT))
            udp.send(payload)
            return udp.recv(512) == payload
    with socket.create_connection((server, HTTP_PORT), timeout=.65, source_address=(local, 0)) as tcp:
        if protocol == "tcp":
            return True
        tcp.sendall(b"GET / HTTP/1.0\r\nHost: lab\r\nX-Padding: " + b"x" * size + b"\r\n\r\n")
        with tcp.makefile("rb") as stream:
            return b"200 OK" in stream.readline(512) and stream.read(4096).endswith(b"netlab")


def sender(clients, server, journal):
    def send(local, protocol, size, phase):
        start = time.monotonic()
        result = command(*clients[local], sys.executable, "-m", "lab.live", "_probe", server,
                         local, protocol, str(size), check=False, timeout=4)
        if result.returncode not in (0, 1):
            raise RuntimeError(f"Client probe failed: {result.stderr}")
        journal.append({"phase": phase, "source": local, "protocol": protocol, "application_payload_bytes": size,
                        "success": result.returncode == 0, "elapsed_ms": (time.monotonic() - start) * 1000})
        return result.returncode == 0
    return send


def check_capture(output, runtime, send, clients, server, rng, windows, temp):
    from lab.pcap_ingestion import read_capture
    from lab.evaluation import PACKET_COLUMNS
    from lab.formula_validation import WindowChecks

    pcap = temp / "independent.pcap"
    formulas = WindowChecks(runtime.settings)
    packet_rows, features, predictions, mitigations, resources, transitions = [], [], [], [], [], []
    retained = deque(maxlen=runtime.analyzer.feature_extractor.max_packets)
    with (temp / "tcpdump.log").open("w+") as log:
        independent = subprocess.Popen(
            ["tcpdump", "-i", BRIDGE, "-nn", "-U", "-s", "0", "-w", str(pcap), "ip"],
            stdout=subprocess.DEVNULL, stderr=log, env=os.environ | {"LC_ALL": "C"},
        )
        try:
            def capture_logs():
                return (temp / "tcpdump.log").read_text()

            until(lambda: "listening on" in capture_logs() or independent.poll() is not None,
                  "Independent tcpdump capture failed to start")
            if independent.poll() is not None:
                raise RuntimeError(capture_logs())
            runtime.sniffer.start(enable_live=True)
            until(lambda: runtime.sniffer.mode == "live" or runtime.sniffer.get_stats()["last_error"],
                  "Scapy capture failed to start")
            if runtime.sniffer.mode != "live":
                raise RuntimeError(runtime.sniffer.get_stats()["last_error"])
            size = runtime.analyzer.window_seconds
            origin = int(time.time()) + 1
            time.sleep(max(0, origin - time.time()))
            for index in range(windows):
                start = origin + index * size
                end = start + size
                active = rng.sample(list(clients), rng.randint(1, len(clients)))
                plan = list(("http", "tcp", "udp", "icmp")) if index == 0 else []
                plan += rng.choices(("http", "tcp", "udp", "icmp"), k=rng.randrange(4))
                rng.shuffle(plan)
                for protocol in plan:
                    if time.time() >= end - 2:
                        break
                    send(rng.choice(active), protocol, rng.randint(16, 240), f"window-{index}")
                    time.sleep(rng.choice((.08, .15, .40, .65)))
                time.sleep(max(0, end - time.time()))
                observations = runtime.sniffer.drain_packets(max_items=runtime.sniffer.packet_queue.maxsize)
                snapshot = runtime.process_packets(observations, reference_time=end, persist=False, input_mode="live_capture")
                baseline = runtime.analyzer.anomaly_detector
                state = {k: getattr(baseline, k) for k in ("mean_pps", "mean_bps", "variance_pps", "windows_observed")}
                retained.extend(observations)
                included = [p for p in retained if p.timestamp >= start]
                formulas.verify(str(start), included, snapshot, state)
                key = {"run": "live", "window_start": start, "window_end": end}
                packet_rows.extend({k: v for k, v in key.items() if k != "window_end"} |
                                   {"original_timestamp": str(packet.timestamp)} | packet.model_dump()
                                   for packet in observations)
                features.append(key | snapshot["traffic"])
                predictions.append(key | snapshot["threat"])
                mitigations.append(key | snapshot["mitigation"] | {"enforcement_verified": False})
                resources.append(key | snapshot["guardian"]["resources"] | snapshot["guardian"]["dai_inputs"])
                transitions.append(key | {"state": snapshot["guardian"]["guardian_state"],
                                          "driver": snapshot["guardian"]["state_driver_dai"]})
                if observations:
                    write_json(output / "dashboard_observation.json",
                               {"snapshot": snapshot, "sniffer": runtime.sniffer.get_stats(), "window_start": start})
            stats = runtime.sniffer.get_stats()
            if stats["mode"] != "live" or stats["last_error"]:
                raise RuntimeError(f"Scapy stopped during capture: {stats}")
        finally:
            runtime.sniffer.stop()
            stop_process(independent, signal.SIGINT)

    stats["kernel_dropped_packets"] = runtime.sniffer.get_stats()["kernel_dropped_packets"]
    captured, _ = read_capture(pcap, runtime.analyzer.window_seconds, 5000, windows + 2)
    expected_frames = [p for batch in captured for p in batch.packets]
    sort_key = ("src_ip", "dst_ip", "protocol", "src_port", "dst_port", "tcp_flags", "packet_size")
    expected_groups, observed_groups = {}, {}
    for packet in expected_frames:
        data = packet.model_dump()
        expected_groups.setdefault(tuple(data[k] for k in sort_key), []).append(packet.timestamp)
    for data in packet_rows:
        observed_groups.setdefault(tuple(data[k] for k in sort_key), []).append(data["timestamp"])
    matches = (expected_groups.keys() == observed_groups.keys() and all(
        len(expected_times) == len(observed_groups[k]) and all(abs(a - b) <= .001 for a, b in
            zip(sorted(expected_times), sorted(observed_groups[k]))) for k, expected_times in expected_groups.items()))
    endpoints = set(clients) | {server}
    correct_endpoints = all(row["src_ip"] in endpoints and row["dst_ip"] in endpoints for row in packet_rows)
    protocols = Counter(row["protocol"] for row in packet_rows)
    kernel_drops = next((int(line.split()[0]) for line in capture_logs().splitlines()
                         if "packets dropped by kernel" in line or "packet dropped by kernel" in line), None)
    passed = (matches and correct_endpoints and {"TCP", "UDP", "ICMP"} <= protocols.keys()
              and sum(protocols.values()) == stats["captured_packets"]
              and stats["dropped_packets"] == stats["kernel_dropped_packets"] == kernel_drops == 0
              and all(row["status"] == "PASS" for row in formulas.rows))
    truth = [{"window_start": row["window_start"], "label": "ordinary_lab_activity",
              "attack": False, "scored": True} for row in predictions]
    false_positives = sum(row["status"] != "NORMAL" for row in predictions)
    detection = {"unit": "window", "tp": 0, "tn": len(truth) - false_positives, "fp": false_positives, "fn": 0,
                 "false_positive_rate": false_positives / len(truth)}
    tables = {"observed_packets": packet_rows, "feature_windows": features, "detection_predictions": predictions,
              "mitigation_results": mitigations, "resource_measurements": resources,
              "guardian_transitions": transitions, "formula_validation": formulas.rows,
              "ground_truth": truth, "confusion_matrix": [detection]}
    for table, rows in tables.items():
        write_csv(output / f"{table}.csv", rows, PACKET_COLUMNS if table == "observed_packets" else None)
    return {"status": "PASS" if passed else "FAIL", "scapy": stats, "tcpdump_packets_read": len(expected_frames),
            "tcpdump_kernel_drops": kernel_drops, "observations_match_including_metadata_and_time": matches,
            "protocols": protocols, "endpoints_match": correct_endpoints}


def check_firewall(runtime, send, clients, server):
    target, control, *_ = clients
    allowed, reason, _ = runtime.mitigation.validator.validate_ip(target)
    if allowed:
        raise RuntimeError("Expected the production policy to protect the private test client")
    prefix = ["iptables", "-w", "2"]
    rule = ["INPUT", "-i", BRIDGE, "-s", target + "/32", "-d", server + "/32",
            "-p", "tcp", "--dport", str(HTTP_PORT), "-j", "DROP"]
    baseline = command(*prefix, "-S").stdout
    reachable = all([send(target, "http", 32, "before"), send(control, "http", 32, "before")])
    if not reachable:
        raise RuntimeError("Both clients must reach the service before installation")
    started = time.monotonic()
    command(*prefix, "-I", *rule)
    installed_at = time.monotonic()
    deleted = False
    try:
        installed = command(*prefix, "-C", *rule, check=False).returncode == 0
        restricted = not send(target, "http", 32, "rule-present")
        restriction_confirmed = time.monotonic()
        unrelated = send(control, "http", 32, "rule-present")
    finally:
        command(*prefix, "-D", *rule)
        deleted = True
    restored = send(target, "http", 32, "after")
    clean = command(*prefix, "-S").stdout == baseline
    passed = all((installed, restricted, unrelated, deleted, restored, clean))
    return {
        "status": "PASS" if passed else "FAIL", "target": target, "control": control, "server": server,
        "firewall_mode": "live_isolated_rule_probe", "application_firewall_mode": runtime.mitigation.firewall.mode,
        "production_validator": reason, "reachable_before": reachable, "rule_verified": installed,
        "selected_client_restricted": restricted, "unrelated_client_reachable": unrelated,
        "rule_removed": deleted, "connectivity_restored": restored, "rules_restored": clean,
        "enforcement_verified": passed, "rule_install_ms": (installed_at - started) * 1000,
        "verified_enforcement_ms": (restriction_confirmed - started) * 1000 if passed else None,
        "verified_latency_basis": "Includes rule command, verification, process startup and client timeout",
    }


def worker(parent, subnet, seed, windows, output, mode):
    from core_runtime import NetAegisRuntime

    output.mkdir(parents=True, exist_ok=False)
    journal = []
    result = {"status": "FAIL", "mode": mode}
    try:
        with tempfile.TemporaryDirectory(prefix="netaegis-live-") as temporary, ExitStack() as stack:
            temp = Path(temporary)
            stack.callback(close_validation_logs)
            namespace, expected, server, clients = setup(stack, parent, subnet, seed)
            result["isolation"] = {"namespace": namespace, "links": sorted(expected),
                                   "subnet": str(subnet), "external_routes": False,
                                   "server": server, "clients": list(clients)}
            serve(server, stack)
            runtime = NetAegisRuntime(settings_for(temp, packet_capture_enabled=mode == "capture",
                                                  network_interface=BRIDGE, simulation_enabled=False))
            send = sender(clients, server, journal)
            if mode == "capture":
                result.update(check_capture(output, runtime, send, clients, server, Random(seed), windows, temp))
                result["status"] = "PASS" if result["status"] == "PASS" and journal and all(
                    row["success"] for row in journal) else "FAIL"
            else:
                result.update(check_firewall(runtime, send, clients, server))
            validate_isolation(expected, subnet)
    except (RuntimeError, OSError, subprocess.SubprocessError, ValueError) as error:
        detail = str(error)
        if isinstance(error, subprocess.CalledProcessError):
            detail = error.stderr.strip() or detail
        result.update(status="BLOCKED" if not journal else "FAIL", error=detail)
    write_json(output / "live_results.json", result)
    write_json(output / "experiment_config.json", {"mode": mode, "seed": seed, "windows": windows, "subnet": str(subnet)})
    write_csv(output / "random_seeds.csv", [{"seed": seed}])
    for row in journal:
        row["intentional_restriction"] = row["phase"] == "rule-present" and row["source"] == result.get("target")
    write_csv(output / "service_availability.csv", journal,
              ["phase", "source", "protocol", "application_payload_bytes", "success", "elapsed_ms", "intentional_restriction"])
    if mode == "firewall":
        write_csv(output / "mitigation_results.csv", [result | {"isolation": json.dumps(result.get("isolation"))}])
    lines = ["# Isolated NetAegis network experiment", "", f"Mode `{mode}` finished with status **{result['status']}**.",
             "", "See live_results.json for the observations, scope and any blocking condition.",
             "The temporary namespace and its interfaces are released when the supervising processes exit."]
    if journal:
        ordinary = [row for row in journal if not row["intentional_restriction"]]
        lines.extend(["", f"Successful ordinary connectivity checks totaled {sum(row['success'] for row in ordinary)} of {len(ordinary)}."])
    (output / "FINAL_REAL_WORLD_EVALUATION.md").write_text("\n".join(lines) + "\n")
    return 0 if result["status"] == "PASS" else 1


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    subcommands = parser.add_subparsers(dest="mode", required=True)
    for mode in ("capture", "firewall"):
        lab = subcommands.add_parser(mode)
        lab.add_argument("--authorized", action="store_true", required=True)
        lab.add_argument("--output", type=Path, required=True)
        lab.add_argument("--seed", type=int, required=True)
        lab.add_argument("--windows", type=int, choices=(2, 3, 4), default=2)
    subcommands.add_parser("cleanup")
    traffic = subcommands.add_parser("_probe")
    traffic.add_argument("server")
    traffic.add_argument("local")
    traffic.add_argument("protocol", choices=("http", "tcp", "udp", "icmp"))
    traffic.add_argument("size", type=int, choices=range(16, 241), metavar="16..240")
    internal = subcommands.add_parser("_worker")
    internal.add_argument("parent")
    internal.add_argument("subnet", type=ipaddress.IPv4Network)
    internal.add_argument("seed", type=int)
    internal.add_argument("windows", type=int, choices=(2, 3, 4))
    internal.add_argument("output", type=Path)
    internal.add_argument("operation", choices=("capture", "firewall"))
    args = parser.parse_args()
    if args.mode == "cleanup":
        print("The lab uses unnamed namespaces. Exiting the supervised run releases every lab link and rule.")
        return 0
    if args.mode == "_probe":
        try:
            return 0 if probe(args.server, args.local, args.protocol, args.size) else 1
        except OSError:
            return 1
    if args.mode == "_worker":
        return worker(args.parent, args.subnet, args.seed, args.windows, args.output, args.operation)

    required = {"ip", "unshare", "nsenter", "ping", "tcpdump" if args.mode == "capture" else "iptables"}
    missing = sorted(binary for binary in required if not shutil.which(binary))
    if missing:
        parser.error("Missing Linux tools " + ", ".join(missing))
    if args.output.exists():
        parser.error("Use a new output directory")
    try:
        subnet = choose_subnet(Random(args.seed))
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        parser.exit(1, f"Could not establish a nonconflicting lab subnet: {error}\n")
    parent = os.readlink("/proc/self/ns/net")
    child = subprocess.Popen(
        ["unshare", "--user", "--map-root-user", "--net", "--", sys.executable, "-m", "lab.live",
         "_worker", parent, str(subnet), str(args.seed), str(args.windows), str(args.output.resolve()), args.mode],
        start_new_session=True,
    )
    try:
        returncode = child.wait(timeout=80)
    except (subprocess.TimeoutExpired, KeyboardInterrupt):
        returncode = 1
    finally:
        # Also reap descendants if the worker died before unwinding its context.
        try:
            os.killpg(child.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        child.wait(timeout=5)
    if not args.output.is_dir():
        args.output.mkdir(parents=True)
        write_json(args.output / "live_results.json", {"status": "BLOCKED", "mode": args.mode, "exit_code": returncode,
                                                      "reason": "Disposable namespace worker did not start"})
    return returncode


if __name__ == "__main__":
    raise SystemExit(main())

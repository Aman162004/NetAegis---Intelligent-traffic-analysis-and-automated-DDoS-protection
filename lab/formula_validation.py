"""Reference calculations for the actual observations in a blind run."""

from collections import Counter
from math import fsum, log2, sqrt
from types import SimpleNamespace

from validation.mathematics import Checks, detector_expectations


class WindowChecks(Checks):
    def __init__(self, settings):
        super().__init__()
        self.config = settings.thresholds
        self.adapt = settings.guardian_enabled
        self.guardian_window = settings.guardian_window_seconds
        self.mean = self.mean_bytes = None
        self.variance = 0.0
        self.count = 0
        self.state = "NORMAL"
        self.stable = 0
        self.restoration = 0.5

    def verify(self, identifier, packets, snapshot, baseline_after):
        traffic = snapshot["traffic"]
        size = len(packets)
        bytes_total = sum(item.packet_size for item in packets)
        width = traffic["window_seconds"]
        sources = Counter(p.src_ip for p in packets)
        targets = Counter(p.dst_ip for p in packets)
        protocols = Counter(p.protocol for p in packets)
        udp_bytes = sum(p.packet_size for p in packets if p.protocol == "UDP")
        icmp_bytes = sum(p.packet_size for p in packets if p.protocol == "ICMP")
        syn = sum("S" in p.tcp_flags for p in packets if p.protocol == "TCP")
        ack = sum("A" in p.tcp_flags for p in packets if p.protocol == "TCP")
        syn_only = sum("S" in p.tcp_flags and "A" not in p.tcp_flags
                       for p in packets if p.protocol == "TCP")
        fractions = {key: round(count / size, 4) for key, count in protocols.items()}
        ratio = lambda count: round(count / size, 4) if size else 0.0
        features = {
            "total_packets": size, "pps": round(size / width, 3), "bps": round(bytes_total / width, 2),
            "avg_packet_size": round(bytes_total / size, 2) if size else 0.0,
            "unique_src_ips": len(sources), "unique_dst_ips": len(targets),
            "source_entropy": round(-fsum((n / size) * log2(n / size) for n in sources.values()), 4),
            "protocol_distribution": fractions,
            "source_ip_distribution": {ip: ratio(n) for ip, n in sources.most_common(20)},
            "top_source_share": ratio(max(sources.values(), default=0)),
            "dst_ip_concentration": ratio(max(targets.values(), default=0)),
            "syn_packets": syn, "ack_packets": ack, "syn_only_attempts": syn_only,
            "syn_ack_ratio": round(syn / ack, 3) if ack else float(syn),
            "udp_pps": round(protocols["UDP"] / width, 3), "udp_bps": round(udp_bytes / width, 2),
            "icmp_pps": round(protocols["ICMP"] / width, 3),
            "icmp_avg_size": round(icmp_bytes / protocols["ICMP"], 2) if protocols["ICMP"] else 0.0,
            "top_src_ports": [port for port, _ in Counter(
                p.src_port for p in packets if p.src_port is not None).most_common(5)],
            **{key.lower() + "_count": protocols[key] for key in ("TCP", "UDP", "ICMP")},
            **{key.lower() + "_ratio": fractions.get(key, 0.0) for key in ("TCP", "UDP", "ICMP")},
        }
        inputs = {"count": size, "bytes": bytes_total, "width": width, "sources": dict(sources)}
        for key, expected in features.items():
            self.add("features", identifier, key, expected, traffic[key], inputs=inputs)
        self.add("features", identifier, "bits_per_second", round(bytes_total / width, 2) * 8,
                 snapshot["traffic"]["bits_per_second"], inputs=inputs)

        detector_config = self.config["detection"]
        expected = list(detector_expectations(SimpleNamespace(**features, window_seconds=width),
                                              detector_config, self.mean, self.mean_bytes))
        ewma = detector_config["ewma"]
        std = max(sqrt(self.variance), ewma["min_std_dev"])
        baseline = self.mean or 0.0
        threshold = round(baseline + ewma["z_score_threshold"] * std, 3) if self.mean is not None else 0.0
        z_score = (features["pps"] - baseline) / std
        warmed = self.count >= ewma["warmup_windows"]
        score = round(min(100, max(z_score / max(ewma["z_score_threshold"] * 1.5, 1), 0) * 100), 2) if warmed else 0
        triggered = warmed and z_score >= ewma["z_score_threshold"] and features["pps"] > threshold
        confidence = (round(min(.25 + max(z_score - 1, 0) * .15, .94), 3) if warmed
                      else .15 if self.mean is not None else .10)
        expected.append(("anomaly", score, triggered, confidence, "STATISTICAL_TRAFFIC_ANOMALY"))
        for (name, score, triggered, confidence, category), actual in zip(expected, snapshot["detectors"], strict=True):
            for field, value in (("score", score), ("triggered", triggered),
                                 ("confidence", round(confidence, 3)), ("attack_type", category)):
                self.add(name, identifier, field, value, actual[field], tolerance=0.00001)
        self.add("EWMA", identifier, "dynamic_threshold", threshold,
                 snapshot["detectors"][-1]["details"]["dynamic_threshold"], tolerance=0.00101)
        risk_settings = self.config["risk_scoring"]
        weights = list(risk_settings["weights"].values())
        weights = [value / sum(weights) for value in weights]
        risk = round(.55 * sum(d[1] * weight for d, weight in zip(expected, weights, strict=True))
                     + .45 * max(d[1] for d in expected), 2)
        triggered_results = [d for d in expected if d[2]]
        status = ("CONFIRMED_ATTACK" if (len(triggered_results) >= 2 and risk >= 60) or risk >= 75
                  else "SUSPICIOUS" if triggered_results or risk >= 25 else "NORMAL")
        primary = max(triggered_results or expected, key=lambda d: (d[1] * d[3], d[1]) if triggered_results else d[1])
        self.add("risk", identifier, "score", risk, snapshot["threat"]["risk_score"], tolerance=.00001)
        self.add("classification", identifier, "status", status, snapshot["threat"]["status"])
        self.add("classification", identifier, "category", primary[-1] if status != "NORMAL" else "NORMAL_TRAFFIC",
                 snapshot["threat"]["attack_type"])
        if status != "CONFIRMED_ATTACK" and not any(d[2] and d[1] >= 70 for d in expected[:-1]):
            alpha = ewma["alpha"]
            if self.mean is None:
                self.mean, self.mean_bytes = features["pps"], features["bps"]
            else:
                self.variance = (1 - alpha) * self.variance + alpha * (features["pps"] - self.mean) ** 2
                self.mean = (1 - alpha) * self.mean + alpha * features["pps"]
                self.mean_bytes = (1 - alpha) * self.mean_bytes + alpha * features["bps"]
            self.count += 1
        for key, value in dict(mean_pps=self.mean, mean_bps=self.mean_bytes,
                               variance_pps=self.variance, windows_observed=self.count).items():
            self.add("EWMA", identifier, key, value, baseline_after[key], tolerance=1e-8)
        self.verify_guardian(identifier, snapshot["guardian"])

    def verify_guardian(self, identifier, guardian):
        config = self.config["guardian"]
        counts, actual = guardian["event_counts"], guardian["alert_telemetry"]
        resources = guardian["resources"]
        inputs = {"alerts": actual["alert_count_window"], "queue": actual["pending_queue_size"],
                  "rules": counts["firewall_changes"], "storage": guardian["dai_inputs"]["evidence_storage_mb"],
                  "cpu": resources["cpu_percent"], "memory": resources["memory_percent"]}
        rate = round(inputs["alerts"] / self.guardian_window, 4)
        dup_rate = round(actual["duplicate_alerts"] / inputs["alerts"], 4) if inputs["alerts"] else 0.0
        self.add("alert_pressure", identifier, "alert_rate", rate, actual["alert_rate"], inputs=inputs)
        self.add("alert_pressure", identifier, "duplicate_rate", dup_rate, actual["duplicate_rate"], inputs=inputs)
        metrics = (rate, inputs["queue"], inputs["rules"] / self.guardian_window,
                   inputs["storage"], inputs["cpu"], inputs["memory"])
        budget_names = ("alert_rate_per_sec", "max_alert_queue", "firewall_actions_per_sec",
                        "pcap_storage_mb", "cpu_percent", "memory_percent")
        names = ("alert_pressure", "queue_pressure", "firewall_pressure", "evidence_pressure",
                 "cpu_pressure", "memory_pressure")
        terms = {}
        for key, value, limit in zip(names, metrics, budget_names, strict=True):
            terms[key] = round(min(1, value / config["budgets"][limit]), 4)
            self.add("DAI", identifier, key, terms[key], guardian["dai_components"][key], inputs=inputs)
        weighted = 0.0
        for key, weight in config["dai_weights"].items():
            weighted += weight * terms[key]
        score = round(weighted * 100, 2)
        legacy_terms = (min(1, counts["alerts"] / 50), min(1, counts["firewall_changes"] / 20),
                        min(1, counts["pcap_jobs"] / 10), max(inputs["cpu"], inputs["memory"]) / 100,
                        min(1, counts["unique_sources"] / 100))
        legacy = round(100 * sum(a * b for a, b in zip(legacy_terms, (.25, .25, .15, .25, .10), strict=True)), 2)
        self.add("DAI", identifier, "score", score, guardian["dai_score"], inputs=inputs)
        self.add("defense_amplification", identifier, "legacy_score", legacy, guardian["defense_amplification_index"], inputs=inputs)
        driver = max(score, legacy)
        self.add("DAI", identifier, "state_driver", driver, guardian["state_driver_dai"], inputs=inputs)
        thresholds = config["thresholds"]
        watch, guarded, recovery = (thresholds[key] for key in ("watch", "guarded", "recovery"))
        if self.adapt:
            old = self.state
            if driver >= guarded:
                self.state = "GUARDED"
            elif old in ("NORMAL", "RECOVERY") and driver >= watch:
                self.state = "WATCH"
            elif (old == "WATCH" and driver <= recovery) or (old == "GUARDED" and driver < watch):
                self.state = "RECOVERY"
            if (old == "RECOVERY") != (self.state == "RECOVERY"):
                self.stable, self.restoration = 0, .5
            if self.state == "RECOVERY":
                required = config["recovery_stable_windows"]
                if driver <= recovery:
                    self.stable += 1
                    self.restoration = min(1.0, round(.5 + .5 * self.stable / required, 3))
                    if self.stable >= required:
                        self.state = "NORMAL"
                else:
                    self.stable = max(0, self.stable - 1)
                    step_rate = config.get("recovery_step_rate", .25)
                    self.restoration = max(.5, round(self.restoration - step_rate / 2, 3))
        self.add("state", identifier, "state", self.state, guardian["guardian_state"], inputs={"driver": driver})
        self.add("recovery", identifier, "restoration", self.restoration, guardian["recovery"]["restoration_factor"])
        self.add("recovery", identifier, "stable_windows", self.stable, guardian["recovery"]["stable_windows"])
        legacy_mode = ("EMERGENCY" if legacy >= 75 else "DEGRADED" if legacy >= 45 else "NORMAL") if self.adapt else "NORMAL"
        budget = guardian["defense_budget"]
        self.add("budget", identifier, "allow_auto_ban", legacy_mode != "EMERGENCY", budget["allow_auto_ban"])
        evidence_allowed = legacy_mode == "NORMAL" and (
            self.state != "GUARDED" and (self.state != "RECOVERY" or self.restoration >= .75))
        self.add("budget", identifier, "allow_pcap_capture", evidence_allowed, budget["allow_pcap_capture"])
        self.add("budget", identifier, "allow_deep_inspection", evidence_allowed, budget["allow_deep_inspection"])
        for key, used in budget["usage"].items():
            self.add("budget", identifier, f"{key}_within_limit", True, 0 <= used <= budget["limits"][key])

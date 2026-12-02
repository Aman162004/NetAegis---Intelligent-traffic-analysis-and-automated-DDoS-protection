(() => {
  "use strict";
  const api = window.NetAegisAPI;
  const chart = window.NetAegisCharts;
  const byId = id => document.getElementById(id);
  const pages = [...document.querySelectorAll("[data-pages]")];
  const observationPanels = [".input", ".classification", ".investigation", ".topology", ".diversity"]
    .map(selector => document.querySelector(selector));
  const links = [...document.querySelectorAll("nav a")];
  const pageNames = links.map(link => link.hash.slice(1));
  let page = "soc";
  let overview = {};
  let settings = {};
  let simulation = {};
  let scenarios = {};
  let detailSequence = 0;
  let pageSequence = 0;
  let entries = [];
  let offset = 0;
  let selectedNode = "protected-host";
  let history = [];
  let paused = false;
  let pausedRows = [];
  let positions = [];
  let historyLoaded = false;
  let connectionError = false;

  const human = value => value == null ? "—" : String(value).replaceAll("_", " ");
  const number = (value, digits = 1) => value == null || !Number.isFinite(Number(value)) ? "—" : Number(value).toLocaleString(undefined, { maximumFractionDigits: digits });
  const unit = (value, suffix, digits = 1) => value == null ? "—" : number(value, digits) + suffix;
  const stamp = value => value ? String(value).slice(0, 19).replace("T", " ") + " UTC" : "—";

  function element(tag, text, className) {
    const node = document.createElement(tag);
    if (text != null) node.textContent = text;
    if (className) node.className = className;
    return node;
  }
  function text(id, value) {
    const node = byId(id);
    if (node.textContent !== value) node.textContent = value;
  }
  function setTone(node, tone) { node.dataset.tone = tone || ""; }
  function panelTone(id, tone) { setTone(byId(id).closest(".panel"), tone); }
  function threatTone(status, severity) {
    if (status === "CONFIRMED_ATTACK" || severity === "CRITICAL") return "danger";
    if (status === "SUSPICIOUS" || status === "OPEN") return "suspicious";
    if (status === "NORMAL") return "safe";
    return "";
  }
  function incidentTone(incident) {
    const severity = incident.details?.risk_level ?? incident.risk_level;
    return threatTone(incident.status, severity) || (severity ? "suspicious" : "");
  }
  function mitigationTone(result) {
    if (result === "FAILED") return "danger";
    if (result === "SUCCESS") return "safe";
    if (result === "DRY_RUN_APPLIED" || result === "POLICY_TRACKED") return "suspicious";
    return "";
  }
  const guardianTones = { NORMAL: "safe", WATCH: "suspicious", GUARDED: "danger", RECOVERY: "suspicious" };
  const observationLabels = { safe: "SAFE", suspicious: "SUSPICIOUS", danger: "DANGER" };

  function renderObservation() {
    const latest = overview.threat;
    const unavailable = connectionError || overview.detection_status === "DEGRADED";
    const tone = unavailable ? "" : threatTone(latest?.status, latest?.risk_level);
    const label = unavailable ? "UNAVAILABLE" : observationLabels[tone] || "AWAITING DATA";
    const status = byId("observation-status");
    setTone(status, tone);
    text("observation-status", "OBSERVATION · " + label);
    status.title = tone && latest.timestamp ? "Latest evaluated sample · " + stamp(latest.timestamp) : "";
    for (const panel of observationPanels) setTone(panel, tone);
    return tone;
  }

  function metrics(id, values) {
    byId(id).replaceChildren(...values.flatMap(([key, value, tone]) => {
      const detail = element("dd", value ?? "—");
      if (tone) setTone(detail, tone);
      return [element("dt", key), detail];
    }));
  }
  function badge(id, value, tone) {
    const node = byId(id);
    node.className = "badge " + (tone || "");
    node.textContent = value;
  }
  function showError(error) {
    byId("error").hidden = !error;
    text("error", error?.message || "");
  }
  function empty(message) { return element("p", message, "empty"); }
  function button(label, action) {
    const control = element("button", label);
    control.type = "button";
    control.addEventListener("click", action);
    return control;
  }
  function meter(label, value, description, max = 100, tone) {
    const wrapper = element("div", null, "meter-row");
    if (tone) setTone(wrapper, tone);
    const caption = element("div", null, "meter-label");
    caption.append(element("span", label), element("span", description));
    const indicator = element("progress");
    indicator.max = Math.max(1, max);
    indicator.value = value;
    indicator.setAttribute("aria-label", label);
    wrapper.append(caption, indicator);
    return wrapper;
  }
  function eventList(target, values, format, fallback, toneFor) {
    const list = element("ol", null, "event-list");
    list.append(...values.map(value => {
      const item = element("li");
      if (toneFor) setTone(item, toneFor(value));
      item.append(...format(value));
      return item;
    }));
    byId(target).replaceChildren(values.length ? list : empty(fallback));
  }
  function markedStatus(state) {
    const label = element("strong", state || "—");
    setTone(label, guardianTones[state]);
    return label;
  }

  const sourceOrigins = {
    live_capture: "Live capture",
    offline_pcap: "Offline PCAP",
    randomized_synthetic: "Randomized synthetic",
    synthetic_demo: "Simulation demo",
  };

  function renderHeader() {
    const modes = {
      live_capture: "LIVE NETWORK CAPTURE",
      offline_pcap: "OFFLINE PCAP ANALYSIS",
      randomized_synthetic: "RANDOMIZED SYNTHETIC EVALUATION",
      synthetic_demo: "SIMULATION DEMO",
    };
    const capturing = overview.capture_active ?? (overview.sniffer?.mode === "live");
    const origin = overview.input_mode ?? (overview.simulation_mode ? "synthetic_demo" : capturing ? "live_capture" : "idle");
    const mode = origin === "live_capture" && !capturing
      ? "LIVE CAPTURE STOPPED" : modes[origin] || "NO CAPTURE";
    badge("system", overview.status || "CONNECTING", overview.status === "ONLINE" ? "good" : "warn");
    badge("mode", mode, origin === "live_capture" && capturing ? "good" : "warn");
    const detection = overview.detection_status;
    badge("detection-status", "DETECTION " + (detection || "—"), detection === "ACTIVE" ? "good" : detection === "DEGRADED" ? "bad" : "");
    const state = overview.guardian?.guardian_state;
    badge("guardian-status", "GUARDIAN " + (state || "—"));
    setTone(byId("guardian-status"), guardianTones[state]);
  }

  function drawSparkline(values) {
    chart.sparkline(byId("traffic-spark"), values, byId("observation-status").dataset.tone);
  }

  function renderTraffic() {
    const t = overview.traffic || {};
    const capture = overview.sniffer || {};
    const ewma = (overview.detectors || []).find(item => item.detector === "anomaly_detector")?.details || {};
    text("pps", number(t.pps));
    drawSparkline(history.slice(-24).map(row => row.pps));
    metrics("traffic", [
      ["In window", number(t.total_packets, 0)], ["EWMA baseline / threshold", [ewma.baseline_mean_pps, ewma.dynamic_threshold].map(n => number(n)).join(" / ")],
      ["TCP / UDP / ICMP", [t.tcp_count, t.udp_count, t.icmp_count].map(n => number(n, 0)).join(" / ")],
      ["Observed rate", unit(t.bps ?? t.bandwidth, " B/s")],
      ["Capture interface", capture.interface || "—"],
      ["Captured / queue drops", [capture.captured_packets, capture.dropped_packets].map(n => number(n, 0)).join(" / ")],
      ["Firewall mode", human(overview.mitigation?.firewall_mode)],
    ]);
    metrics("diversity", [["Unique sources", number(t.unique_src_ips ?? t.unique_sources, 0)], ["Shannon entropy", unit(t.source_entropy ?? t.entropy, " bits", 3)]]);
    const sources = Object.entries(t.source_ip_distribution || {}).sort((a, b) => b[1] - a[1]).slice(0, 3);
    const nodes = new Map((overview.topology?.nodes || []).map(node => [node.ip, node]));
    byId("distribution").replaceChildren(...(sources.length ? sources.map(([name, share]) => {
      const status = sourceState(nodes.get(name));
      return meter(name, share * 100, unit(share * 100, "%"), 100, sourceTones[status]);
    }) : [empty("Waiting for observed source shares.")]));
  }

  function renderDetection(tone) {
    const results = overview.detectors || [];
    const distribution = overview.attacks?.attack_distribution || {};
    const latest = overview.threat || {};
    const categories = [
      ["TCP SYN Flood", /SYN/], ["UDP Flood", /UDP/], ["ICMP Flood", /ICMP/],
      ["Volumetric Flood", /VOLUMETRIC/], ["Statistical Anomaly", /ANOMALY/], ["Other threats", /^(?!.*(SYN|UDP|ICMP|VOLUMETRIC|ANOMALY))/],
    ];
    const total = Math.max(1, ...Object.values(distribution));
    byId("classification").replaceChildren(...categories.map(([label, match]) => {
      const n = Object.entries(distribution).reduce((sum, [name, count]) => sum + (match.test(name) ? count : 0), 0);
      const current = Boolean(tone && tone !== "safe" && match.test(latest.attack_type || ""));
      return meter(label, n, [number(n, 0), current ? human(latest.risk_level) + " · " + unit(latest.confidence * 100, "%") : null].filter(Boolean).join(" · "), total, current ? tone : "");
    }));
    metrics("investigation", [
      ["Observation", observationLabels[tone] || "—", tone],
      ["Pattern recognition", results.length ? results.filter(r => r.triggered).length + " triggers" : "Awaiting samples"],
      ["Behavioral analysis", results.some(r => /ANOMALY/i.test(r.attack_type)) ? "EWMA" : "Awaiting samples"],
      ["Threat correlation", latest.detector_contributions ? Object.keys(latest.detector_contributions).length + " detector signals" : "—"],
      ["Context enrichment", "N/A"], ["Risk scoring", unit(latest.risk_score, " / 100"), tone],
    ]);
    panelTone("detectors", tone);
    eventList("detectors", results, item => [
      element("strong", human(item.detector) + " · " + (item.triggered ? "TRIGGERED" : "Clear")),
      element("div", item.reasons.join(" · ")),
    ], "No evaluated windows.", item => tone ? (item.triggered ? (tone === "danger" ? "danger" : "suspicious") : "safe") : "");
  }

  const sourceTones = { normal: "safe", suspicious: "suspicious", danger: "danger", blocked: "danger" };
  function sourceState(node) {
    const status = node?.status?.toLowerCase();
    if (status !== "suspicious") return status;
    const latest = overview.threat;
    const matches = latest && latest.attack_type === node.classification &&
      (latest.source_ip === node.ip || latest.distributed_attack);
    const confirmed = matches && threatTone(latest.status, latest.risk_level) === "danger";
    return confirmed || node.mitigation_status === "RULE_INSTALLED" ? "danger" : status;
  }

  function renderTopology() {
    const topology = overview.topology || {};
    const nodes = topology.nodes || [];
    const container = byId("network-nodes");
    const host = topology.host || { id: "protected-host", label: "Protected host", status: "PROTECTED" };
    positions = nodes.map((node, i) => {
      const inner = nodes.length > 12 && i >= 12;
      const group = inner ? nodes.length - 12 : Math.min(12, nodes.length);
      const angle = ((inner ? i - 12 : i) / group) * Math.PI * 2 - Math.PI / 2;
      return { node, status: sourceState(node), x: 50 + (inner ? 23 : 39) * Math.cos(angle), y: 50 + (inner ? 24 : 38) * Math.sin(angle) };
    });
    const layout = [{ node: host, status: "protected", x: 50, y: 50 }, ...positions];
    const focused = document.activeElement?.dataset?.nodeId;
    container.replaceChildren(...layout.map(({ node, status, x, y }) => {
      const control = button(node.ip || node.label || node.id, () => {
        selectedNode = node.id;
        showNode();
      });
      control.dataset.nodeId = node.id;
      control.className = "node " + node.status.toLowerCase() + (node.id === host.id ? " host" : "");
      if (sourceTones[status]) setTone(control, sourceTones[status]);
      control.style.left = x + "%";
      control.style.top = y + "%";
      const label = (node.label || node.ip || node.id) + " · " + (status === "danger" ? "DANGER" : human(node.status));
      control.setAttribute("aria-label", label);
      control.title = label;
      return control;
    }));
    if (focused) [...container.children].find(item => item.dataset.nodeId === focused)?.focus({ preventScroll: true });
    text("topology-count", nodes.length + " SOURCES");
    byId("network-empty").hidden = nodes.length > 0;
    chart.network(byId("network-lines"), positions);
    showNode();

    function showNode() {
      const item = layout.find(({ node }) => node.id === selectedNode)?.node || host;
      for (const control of container.children) control.setAttribute("aria-pressed", String(control.dataset.nodeId === item.id));
      if (item.id === host.id) {
        metrics("node-detail", [["Host / destination", item.ip || item.label], ["Guardian state", item.guardian_state, guardianTones[item.guardian_state]]]);
        return;
      }
      const status = sourceState(item);
      metrics("node-detail", [
        ["Host / source", item.ip || item.label], ["Status", status === "danger" ? "DANGER" : human(item.status), sourceTones[status]],
        ["Protocol", item.protocol], ["Packets", number(item.packet_count, 0)],
        ["PPS", number(item.pps)], ["Risk", number(item.risk_score)],
        ["Classification", human(item.classification)], ["Guardian state", item.guardian_state || item.guardian_decision],
        ["Mitigation", human(item.mitigation_status)], ["Origin", sourceOrigins[item.input_mode] || "—"],
      ]);
    }
  }

  function renderReadiness() {
    const health = overview.engine_health || {};
    const fields = [["Detection", "detection"], ["Guardian", "guardian"], ["Mitigation", "mitigation"], ["Evidence", "evidence"]];
    const values = fields.map(([, key]) => health[key + "_pct"]).filter(value => value != null);
    const lowest = Math.min(...values);
    const readinessTone = value => value == null ? "" : value === 0 ? "danger" : value < 100 ? "suspicious" : "safe";
    panelTone("readiness", values.length ? readinessTone(lowest) : "");
    byId("readiness").replaceChildren(...fields.map(([title, key]) => {
      const value = health[key + "_pct"];
      const gauge = element("div", null, "gauge");
      const ring = element("div", null, "ring");
      ring.style.setProperty("--percentage", (value ?? 0) + "%");
      setTone(ring, readinessTone(value));
      ring.append(element("strong", unit(value, "%", 0)));
      gauge.title = health[key + "_basis"] || title + " readiness";
      gauge.append(ring, element("span", title));
      return gauge;
    }));
  }

  function renderResources() {
    const resources = overview.resources || overview.guardian?.resources || {};
    const io = resources.network_io || {};
    const queue = overview.sniffer || {};
    const pressureTone = value => value == null ? "" : value >= 95 ? "danger" : value >= 85 ? "suspicious" : "safe";
    const queuePercent = queue.max_queue_size && queue.queue_size != null
      ? queue.queue_size * 100 / queue.max_queue_size : null;
    const measured = [resources.cpu_percent, resources.memory_percent, resources.disk_percent, queuePercent]
      .filter(value => value != null);
    panelTone("resources", measured.length ? pressureTone(Math.max(...measured)) : "");
    metrics("resources", [
      ["CPU", unit(resources.cpu_percent, "%"), pressureTone(resources.cpu_percent)],
      ["RAM", unit(resources.memory_percent, "%"), pressureTone(resources.memory_percent)],
      ["Disk", unit(resources.disk_percent, "%"), pressureTone(resources.disk_percent)],
      ["Network RX / TX", unit(io.rx_bps, " B/s") + " / " + unit(io.tx_bps, " B/s")],
      ["Process memory", unit(resources.app_memory_mb, " MiB")], ["Packet processing", unit(overview.traffic?.ingest_pps, " pps")],
      ["Capture queue", queuePercent == null ? "—" : queue.queue_size + " / " + queue.max_queue_size, pressureTone(queuePercent)],
      ["GPU", resources.gpu_status || "N/A"],
    ]);
  }

  function renderGuardian() {
    const g = overview.guardian || {};
    const action = overview.mitigation?.latest;
    const tone = guardianTones[g.guardian_state];
    const preview = byId("guardian-preview");
    panelTone("guardian-preview", tone);
    panelTone("guardian-details", tone);
    preview.replaceChildren(markedStatus(g.guardian_state), document.createTextNode(" · DAI " + unit(g.dai_score ?? g.dai, " / 100") + (action ? " · " + human(action.action) : "")));
    metrics("guardian-details", [
      ["State", g.guardian_state, tone], ["DAI", unit(g.dai_score ?? g.dai, " / 100", 2), tone],
      ["State driver", unit(g.state_driver_dai, " / 100", 2)], ["Evaluated", stamp(g.evaluated_at)],
      ["Reason", g.state_reason], ["Alert pressure", unit((g.alert_telemetry?.alert_rate ?? 0), " alerts/s")],
      ["CPU / memory", unit(g.resources?.cpu_percent, "%") + " / " + unit(g.resources?.memory_percent, "%")],
      ["Resource pressure", g.metrics?.resource_pressure == null ? "—" : unit(g.metrics.resource_pressure * 100, "%")],
      ["Evidence sampling", g.policy?.evidence_sampling_rate == null ? "—" : unit(g.policy.evidence_sampling_rate * 100, "%")],
      ["Recovery", g.recovery ? g.recovery.stable_windows + " / " + g.recovery.stable_windows_required + " stable windows" : "—"],
      ["Latest mitigation decision", human(action?.action)], ["Decision reason", action?.detail],
      ["Guardian inputs", g.simulation_mode ? "Synthetic workload" : "Measured workload"],
    ]);
    const components = g.dai_components || {};
    byId("dai-components").replaceChildren(...Object.entries(components).map(([key, value]) =>
      meter(human(key), value * 100, unit(value * 100, "%", 2) + " · " + unit(value * (g.dai_weights?.[key] ?? 0) * 100, " points", 2))));
    const budget = g.defense_budget || {};
    metrics("budget", Object.entries(budget.limits || {}).map(([key, limit]) => [human(key), (budget.usage?.[key] ?? 0) + " / " + limit + " per minute"]));
    eventList("decisions", [...(g.recent_transitions || [])].reverse(), event => [
      element("time", stamp(event.timestamp)), element("div", event.from_state + " → " + event.to_state + " · DAI " + event.dai_score),
      element("span", event.reason),
    ], "No Guardian transitions have been recorded.", event => guardianTones[event.to_state]);
  }

  function renderIncidents(items = entries) {
    const body = byId("incident-rows");
    const activeTones = items.filter(item => !item.ended_at).map(incidentTone);
    panelTone("incident-rows", ["danger", "suspicious"].find(tone => activeTones.includes(tone)));
    body.replaceChildren();
    if (!items.length) {
      const cell = element("td", "No incidents match this view.", "empty");
      cell.colSpan = 8;
      const row = element("tr");
      row.append(cell);
      body.append(row);
      return;
    }
    for (const item of items) {
      const row = element("tr");
      setTone(row, incidentTone(item));
      const threat = element("td");
      threat.append(button(human(item.attack_type) + (item.simulation_mode ? " [SIM]" : ""), () => inspectIncident(item.event_id)));
      const details = item.details || {};
      row.append(element("td", item.timestamp?.slice(11, 19) || "—"), threat, ...[
        item.source_ip || "Aggregate", item.protocol,
      ].map(value => element("td", value ?? "—")),
      element("td", human(details.risk_level ?? item.risk_level), "incident-severity"),
      element("td", number(item.risk_score)), element("td", human(details.mitigation?.action)),
      element("td", [human(item.status), item.ended_at ? "Ended" : ""].filter(Boolean).join(" · ")));
      body.append(row);
    }
  }

  function download(blob, name) {
    const url = URL.createObjectURL(blob);
    const link = element("a");
    link.href = url;
    link.download = name;
    link.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  async function inspectIncident(id) {
    if (page !== "incidents" && page !== "evidence") location.hash = "incidents";
    const seq = ++detailSequence;
    const target = byId("incident-detail");
    panelTone("incident-detail", "");
    target.replaceChildren(empty("Loading incident…"));
    const key = encodeURIComponent(id);
    try {
      const [summary, metadata] = await Promise.all([
        api.request("/api/incidents/" + key), api.request("/api/evidence/" + key),
      ]);
      if (seq !== detailSequence) return;
      const incident = summary.incident;
      const details = incident.details || {};
      const tone = incidentTone(incident);
      panelTone("incident-detail", tone);
      const report = button("Export JSON report", async () => {
        try {
          const data = await api.request("/api/reports/incidents/" + key);
          download(new Blob([JSON.stringify(data, null, 2)], { type: "application/json" }), id + ".json");
        } catch (error) { showError(error); }
      });
      const controls = element("div", null, "controls");
      controls.append(report);
      if (metadata.evidence?.pcap?.available) controls.append(button("Download PCAP", async () => {
        try { download(await api.downloadPcap("/api/evidence/" + key + "/pcap"), id + ".pcap"); }
        catch (error) { showError(error); }
      }));
      const timeline = element("ol", null, "event-list");
      timeline.append(element("li", stamp(incident.started_at || incident.timestamp) + " · Detection"));
      for (const item of [...summary.mitigations].reverse()) {
        timeline.append(element("li", stamp(item.timestamp) + " · " + human(item.action) + " · " + human(item.result)));
      }
      const values = element("dl", null, "metrics");
      for (const [label, value, metricTone] of [
        ["Incident", id], ["Start", stamp(incident.started_at || incident.timestamp)], ["Last observed", stamp(incident.timestamp)],
        ["End", stamp(incident.ended_at)], ["Source", incident.source_ip || "Aggregate"], ["Protocol", incident.protocol],
        ["Severity", human(details.risk_level ?? incident.risk_level), tone],
        ["Status", human(incident.status) + (incident.ended_at ? " · Ended" : ""), tone],
        ["Risk / confidence", number(incident.risk_score) + " / " + unit(incident.confidence * 100, "%"), tone],
        ["DAI at detection", unit(details.dai_at_detection, " / 100")], ["Guardian state", details.guardian_state],
        ["Guardian reason", details.guardian_reason], ["Current action", human(details.mitigation?.action)],
        ["Mitigation result", human(details.mitigation?.result)], ["Recovery progress", details.recovery ? details.recovery.stable_windows + " stable windows" : "—"],
      ]) {
        const detail = element("dd", value ?? "—");
        if (metricTone) setTone(detail, metricTone);
        values.append(element("dt", label), detail);
      }
      target.replaceChildren(element("h3", human(incident.attack_type) + (incident.simulation_mode ? " [SIM]" : "")), values, controls,
        element("h3", "Incident timeline"), timeline, element("h3", "Detection evidence"),
        element("pre", JSON.stringify(metadata.evidence, null, 2)));
    } catch (error) {
      if (seq === detailSequence) target.replaceChildren(empty(error.message));
    }
  }

  function renderSimulation(result = simulation) {
    simulation = result;
    const active = Boolean(result.active);
    const available = settings.simulation_enabled !== false && !settings.packet_capture_enabled && settings.firewall_mode !== "live";
    byId("sim-start").disabled = active || !available;
    for (const control of document.querySelectorAll("[data-sim]")) {
      const action = control.dataset.sim;
      control.disabled = !available || (action === "pause" && (!active || result.paused)) ||
        (action === "resume" && (!active || !result.paused)) || (action === "stop" && !active);
    }
    text("sim-status", !available ? "Simulation requires dry-run mode with passive capture disabled." :
      result.scenario ? human(result.scenario) + " · " + (result.paused ? "Paused" : active ? "Running" : "Ended") +
        " · " + (result.steps_completed ?? 0) + " / " + (result.steps_total ?? 0) : "Ready");
    const s = result.summary;
    metrics("experiment", s ? [
      ["Ground truth", s.ground_truth_attack ? "Attack scenario" : "Normal scenario"],
      ["Generated metadata events", number(s.total_generated_events, 0)], ["Evaluated windows", number(s.windows_evaluated, 0)],
      ["Detector-positive windows", number(s.detected_events, 0)], ["Correct attack/normal labels", number(s.correctly_classified, 0)],
      ["False-positive windows", number(s.false_positives, 0)], ["Detection time", unit(s.avg_detection_latency_ms, " ms", 3)],
      ["Mitigation decision time", unit(s.avg_mitigation_latency_ms, " ms", 3)], ["Host CPU / RAM", unit(s.cpu_usage, "%") + " / " + unit(s.memory_usage, "%")],
      ["Application RSS", unit(s.process_memory_mb, " MiB")], ["Final Guardian state", s.final_guardian_state],
    ] : [["Results", "Run a scenario to measure the pipeline."]]);
    renderHeader();
  }

  function drawTimeline() {
    const cutoff = Number(byId("time-window").value) * 1000;
    const before = page === "network" && byId("history-before").value;
    const limit = before ? new Date(before).getTime() : Infinity;
    const rows = paused ? pausedRows : history;
    const from = cutoff ? Math.min(Date.now(), limit) - cutoff : -Infinity;
    const subset = rows.filter(row => {
      const timestamp = Date.parse(row.timestamp);
      return timestamp >= from && timestamp <= limit;
    });
    chart.timeline(byId("traffic-chart"), subset, byId("chart-tooltip"));
    drawSparkline(subset.slice(-24).map(row => row.pps));
  }
  function receiveTraffic(row) {
    if (!row?.timestamp) return;
    const index = history.findIndex(item => item.timestamp === row.timestamp);
    if (index !== -1) history[index] = row;
    else history.push(row);
    history.sort((a, b) => Date.parse(a.timestamp) - Date.parse(b.timestamp));
    history = history.slice(-500);
    if (!paused) drawTimeline();
  }
  async function loadHistory() {
    const before = page === "network" && byId("history-before").value;
    const query = new URLSearchParams({ limit: "500" });
    if (before) query.set("before", new Date(before).toISOString());
    const result = await api.request("/api/traffic/history?" + query);
    const unique = new Map([...result.items, ...(before ? [] : history)].map(row => [row.timestamp, row]));
    history = [...unique.values()].sort((a, b) => Date.parse(a.timestamp) - Date.parse(b.timestamp)).slice(-500);
    drawTimeline();
  }

  async function refreshIncidents() {
    const filter = byId("incident-filter").value;
    const current = page;
    const currentOffset = offset;
    const params = new URLSearchParams({ limit: current === "soc" ? 8 : 30, offset: current === "soc" ? 0 : currentOffset });
    if (filter === "Blocked") params.set("blocked", "true");
    else if (filter === "Under investigation") params.set("status", "SUSPICIOUS");
    else if (filter) params.set("severity", filter === "Medium" ? "MODERATE" : filter.toUpperCase());
    const result = await api.request("/api/incidents?" + params);
    if (page !== current || offset !== currentOffset || filter !== byId("incident-filter").value) return;
    entries = result.items;
    renderIncidents();
    byId("previous-incidents").disabled = offset === 0;
    byId("next-incidents").disabled = offset + result.limit >= result.total;
  }

  function renderOverview() {
    renderHeader();
    const tone = renderObservation();
    renderTraffic();
    renderDetection(tone);
    renderTopology();
    renderReadiness();
    renderResources();
    renderGuardian();
    panelTone("mitigation-metrics", mitigationTone(overview.mitigation?.latest?.result));
  }

  async function refreshPage() {
    const current = page;
    const seq = ++pageSequence;
    const routes = {
      detection: "/api/detection", guardian: "/api/guardian", mitigation: "/api/mitigation",
      evidence: "/api/evidence", simulation: "/api/simulation/status", analytics: "/api/analytics", settings: "/api/settings",
    };
    if (current === "soc" || current === "incidents") {
      await refreshIncidents();
      return;
    }
    if (!routes[current]) return;
    const data = await api.request(routes[current]);
    if (page !== current || seq !== pageSequence) return;
    if (current === "detection") {
      metrics("ewma", Object.entries(data.ewma).map(([key, value]) => [human(key), String(value)]));
    } else if (current === "guardian") {
      renderGuardian();
      eventList("decisions", data.decisions, item => [
        element("time", stamp(item.timestamp)), element("div", item.previous_state + " → " + item.current_state + " · " + human(item.decision)),
        element("span", item.reason),
      ], "No Guardian transitions have been recorded.", item => guardianTones[item.current_state]);
    } else if (current === "mitigation") {
      metrics("mitigation-metrics", [["Mode", human(data.firewall_mode)], ["Backend", data.firewall_backend], ["Tracked rate policies", data.rate_limits.length]]);
      eventList("blocks", data.active_blocks, item => [
        element("span", item.ip + " · " + (item.mode === "dry_run" ? "Dry-run decision" : "Rule installed") + " "),
        button("Remove entry", async () => {
          if (window.confirm("Remove the NetAegis entry for " + item.ip + "?")) await act("/api/mitigation/unblock", { ip: item.ip, confirmed: true });
        }),
      ], "No tracked rules or decisions.", item => item.mode === "dry_run" ? "suspicious" : "danger");
      eventList("actions", data.actions, item => [
        element("time", stamp(item.timestamp)), element("div", human(item.action) + " · " + human(item.mode) + " · " + human(item.result)),
      ], "No recorded mitigation actions.", item => mitigationTone(item.result));
    } else if (current === "evidence") {
      eventList("evidence-list", data.items, item => [
        button(human(item.attack_type), () => inspectIncident(item.incident_id)),
        element("div", stamp(item.timestamp) + " · " + human(item.evidence_status) + (item.pcap_available ? " · PCAP available" : "")),
      ], "No evidence has been recorded.");
    } else if (current === "simulation") {
      scenarios = data.scenarios;
      const select = byId("scenario");
      const previous = select.value;
      select.replaceChildren(...Object.entries(scenarios).map(([value, scenario]) => {
        const option = element("option", scenario.name);
        option.value = value;
        return option;
      }));
      if (scenarios[previous]) select.value = previous;
      text("scenario-description", scenarios[select.value]?.description || "");
      renderSimulation(data.status);
    } else if (current === "analytics") {
      const target = byId("analytics");
      const a = data.attacks;
      const p = data.performance;
      const groups = [
        ["Attacks by protocol", a.protocol_distribution], ["Attacks by category", a.attack_distribution],
        ["Severity distribution", a.severity_distribution], ["Guardian state samples", p.guardian_state_distribution],
        ["Performance", {
          "Verified live mitigation success": unit(a.verified_live_success_rate, "%"),
          "Mean detection latency": unit(p.avg_detection_latency_ms, " ms", 3),
          "Mean mitigation latency": unit(p.avg_mitigation_latency_ms, " ms", 3),
          "Labeled simulation accuracy": unit(p.labeled_evaluation?.accuracy_percent, "%"),
          "Labeled simulation false-positive rate": unit(p.labeled_evaluation?.false_positive_percent, "%"),
        }],
      ];
      target.replaceChildren(...groups.flatMap(([name, values]) => [
        element("h3", name), values && Object.keys(values).length ?
          element("pre", Object.entries(values).map(([key, value]) => human(key) + " · " + value).join("\n")) :
          empty("No recorded samples."),
      ]));
      if (data.system_history?.length) {
        const resources = data.system_history.slice(-12).map(row => row.timestamp.slice(11, 19) + " UTC · CPU " + unit(row.cpu_usage, "%") + " · RAM " + unit(row.memory_usage, "%"));
        target.append(element("h3", "Recent resource history"), element("pre", resources.join("\n")));
      }
    } else if (current === "settings") {
      metrics("settings", Object.entries(data).filter(([, value]) => typeof value !== "object").map(([key, value]) => [human(key), String(value)]));
    }
  }

  async function refreshOverview() {
    overview = await api.request("/api/overview");
    if (overview.simulation) renderSimulation(overview.simulation);
    renderOverview();
  }
  async function act(path, payload) {
    try {
      showError(null);
      const response = await api.post(path, payload, settings.hmac_configured);
      await Promise.all([refreshOverview(), refreshPage()]);
      return response;
    } catch (error) { showError(error); }
  }
  async function navigate() {
    page = pageNames.includes(location.hash.slice(1)) ? location.hash.slice(1) : "soc";
    offset = 0;
    byId("workspace").className = page === "soc" ? "soc" : "details";
    for (const link of links) {
      if (link.hash === "#" + page) link.setAttribute("aria-current", "page");
      else link.removeAttribute("aria-current");
    }
    for (const panel of pages) panel.hidden = !panel.dataset.pages.split(" ").includes(page);
    renderTopology();
    drawTimeline();
    try { await refreshPage(); } catch (error) { showError(error); }
  }

  function connect() {
    const url = new URL("/ws/dashboard", location.href);
    url.protocol = location.protocol === "https:" ? "wss:" : "ws:";
    const ws = new WebSocket(url);
    let watchdog;
    function watch() {
      clearTimeout(watchdog);
      watchdog = setTimeout(() => ws.close(), 25000);
    }
    ws.onopen = () => { badge("connection", "WS CONNECTED", "good"); watch(); };
    ws.onclose = () => {
      clearTimeout(watchdog);
      badge("connection", "WS RECONNECTING", "warn");
      setTimeout(connect, 1500);
    };
    ws.onmessage = event => {
      watch();
      let frame;
      try { frame = JSON.parse(event.data); } catch { return; }
      if (frame.event_type === "heartbeat") return;
      if (frame.event_type === "simulation_update") {
        const changed = frame.data.scenario !== simulation.scenario || frame.data.active !== simulation.active;
        renderSimulation(frame.data);
        if (changed || !frame.data.scenario) refreshOverview().catch(showError);
        return;
      }
      if (frame.guardian) overview.guardian = frame.guardian;
      if (frame.data?.simulation) renderSimulation(frame.data.simulation);
      if (frame.data?.traffic) {
        overview.traffic = frame.data.traffic;
        overview.simulation_mode = frame.simulation_mode;
        overview.input_mode = frame.input_mode;
        receiveTraffic(overview.traffic);
      }
      if (frame.topology) overview.topology = frame.topology;
      if (frame.threat) overview.threat = frame.threat;
      if (frame.detectors) {
        overview.detectors = frame.detectors;
        if (overview.detection_status !== "DEGRADED") overview.detection_status = "ACTIVE";
      }
      if (frame.mitigation) overview.mitigation = { ...overview.mitigation, latest: frame.mitigation };
      if (frame.data?.host_resources) overview.resources = frame.data.host_resources;
      else if (frame.data?.resources && !frame.data.traffic) overview.resources = frame.data.resources;
      if (Array.isArray(frame.recent_incidents) && !byId("incident-filter").value && offset === 0) {
        if (page === "soc") renderIncidents(frame.recent_incidents.slice(0, 8));
        if (page === "incidents") {
          const recent = new Set(frame.recent_incidents.map(item => item.event_id));
          entries = [...frame.recent_incidents, ...entries.filter(item => !recent.has(item.event_id))].slice(0, 30);
          renderIncidents();
        }
      }
      renderOverview();
    };
  }

  byId("chart-key").append(...chart.series.map(([name, color]) => {
    const item = element("span", name);
    item.style.setProperty("--node-color", color);
    return item;
  }));
  byId("time-window").addEventListener("change", drawTimeline);
  byId("history-before").addEventListener("change", drawTimeline);
  byId("pause-chart").addEventListener("click", () => {
    paused = !paused;
    pausedRows = paused ? [...history] : [];
    text("pause-chart", paused ? "Resume" : "Pause");
    drawTimeline();
  });
  byId("clear-chart").addEventListener("click", () => { history = []; pausedRows = []; drawTimeline(); });
  byId("load-history").addEventListener("click", async () => {
    try {
      byId("time-window").value = "0";
      paused = false;
      text("pause-chart", "Pause");
      await loadHistory();
    } catch (error) { showError(error); }
  });
  byId("incident-filter").addEventListener("change", () => { offset = 0; refreshIncidents().catch(showError); });
  byId("previous-incidents").addEventListener("click", () => { offset = Math.max(0, offset - 30); refreshIncidents().catch(showError); });
  byId("next-incidents").addEventListener("click", () => { offset += 30; refreshIncidents().catch(showError); });
  byId("recover").addEventListener("click", () => act("/api/guardian/recovery"));
  byId("scenario").addEventListener("change", event => text("scenario-description", scenarios[event.target.value]?.description || ""));
  byId("sim-form").addEventListener("submit", async event => {
    event.preventDefault();
    const data = Object.fromEntries(new FormData(event.target));
    for (const key of ["duration_seconds", "intensity", "source_count"]) {
      if (data[key]) data[key] = Number(data[key]);
      else delete data[key];
    }
    await act("/api/simulation/start", data);
  });
  for (const control of document.querySelectorAll("[data-sim]")) {
    control.addEventListener("click", () => act("/api/simulation/" + control.dataset.sim));
  }
  byId("preview").addEventListener("submit", async event => {
    event.preventDefault();
    const data = Object.fromEntries(new FormData(event.target));
    data.risk_score = Number(data.risk_score);
    data.confidence = Number(data.confidence);
    const result = await act("/api/mitigation/dry-run", data);
    if (result) text("preview-output", human(result.action) + " · " + human(result.result) + " · " + result.detail);
  });
  window.addEventListener("hashchange", navigate);
  new ResizeObserver(() => chart.network(byId("network-lines"), positions)).observe(byId("network-chart"));
  new ResizeObserver(drawTimeline).observe(byId("traffic-chart"));
  function clock() { text("clock", new Date().toISOString().slice(11, 19) + " UTC"); }
  clock();
  setInterval(clock, 1000);

  async function refresh() {
    try {
      if (!Object.keys(settings).length) settings = await api.request("/api/settings");
      if (!historyLoaded) { await loadHistory(); historyLoaded = true; }
      await refreshOverview();
      if (connectionError) { showError(null); connectionError = false; renderOverview(); }
      if (!["network", "soc"].includes(page)) await refreshPage();
      if (page === "soc" && byId("incident-filter").value) await refreshIncidents();
    } catch (error) {
      connectionError = true;
      badge("system", "BACKEND UNAVAILABLE", "bad");
      renderObservation();
      showError(error);
    }
  }
  navigate();
  refresh();
  connect();
  setInterval(refresh, 10000);
})();

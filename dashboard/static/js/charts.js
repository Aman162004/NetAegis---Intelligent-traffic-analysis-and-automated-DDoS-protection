window.NetAegisCharts = (() => {
  const series = [
    ["Normal PPS", "#00e59b", "normal_pps"], ["SYN", "#ffb020", "syn_count"],
    ["UDP", "#00c8ff", "udp_count"], ["ICMP", "#9e89ff", "icmp_count"],
    ["Anomaly", "#ff3b55", "anomaly_count"], ["Mitigation decisions", "#f1ef93", "mitigation_count"],
  ];
  const colors = { normal: "#00e59b", authorized: "#76dbff", suspicious: "#ffb020", danger: "#ff3b55", blocked: "#ff3b55", protected: "#00e59b" };

  function context(canvas) {
    const { width, height } = canvas.getBoundingClientRect();
    if (!width || !height) return null;
    const scale = window.devicePixelRatio || 1;
    canvas.width = Math.round(width * scale);
    canvas.height = Math.round(height * scale);
    const ctx = canvas.getContext("2d");
    ctx.scale(scale, scale);
    return { ctx, width, height };
  }

  function network(canvas, positions) {
    const view = context(canvas);
    if (!view) return;
    const { ctx, width, height } = view;
    const x = width / 2;
    const y = height / 2;
    ctx.strokeStyle = "#163144";
    ctx.lineWidth = 1;
    for (let gx = 0; gx < width; gx += 22) {
      for (let gy = 0; gy < height; gy += 22) ctx.strokeRect(gx, gy, 1, 1);
    }
    for (const scale of [0.19, 0.35, 0.48]) {
      ctx.beginPath();
      ctx.ellipse(x, y, width * scale, height * scale * 0.88, 0, 0, 2 * Math.PI);
      ctx.stroke();
    }
    for (const point of positions) {
      ctx.strokeStyle = colors[point.status] || colors.normal;
      ctx.globalAlpha = point.status === "normal" ? 0.33 : 0.66;
      ctx.beginPath();
      ctx.moveTo(x, y);
      ctx.lineTo(width * point.x / 100, height * point.y / 100);
      ctx.stroke();
    }
  }

  function timeline(canvas, rows, output) {
    const view = context(canvas);
    if (!view) return;
    const { ctx, width, height } = view;
    const padding = { left: 40, right: 8, top: 7, bottom: 18 };
    const plotWidth = Math.max(1, width - padding.left - padding.right);
    const plotHeight = Math.max(1, height - padding.top - padding.bottom);
    const start = Date.parse(rows[0]?.timestamp);
    const end = Date.parse(rows.at(-1)?.timestamp);
    const x = row => padding.left + (end > start ? (Date.parse(row.timestamp) - start) / (end - start) : 0.5) * plotWidth;
    const max = Math.max(1, ...rows.flatMap(row => series.map(([, , key]) => Number(row[key] ?? 0))));
    const y = value => padding.top + (1 - value / max) * plotHeight;
    ctx.font = "10px monospace";
    for (let i = 0; i <= 3; i += 1) {
      const value = max * i / 3;
      const py = y(value);
      ctx.strokeStyle = "#1a4055";
      ctx.beginPath();
      ctx.moveTo(padding.left, py);
      ctx.lineTo(width - padding.right, py);
      ctx.stroke();
      ctx.fillStyle = "#9ab1c2";
      ctx.fillText(Number(value.toPrecision(2)).toString(), 3, py + 3);
    }
    if (!rows.length) {
      ctx.fillText("No traffic samples in this window", padding.left + 12, y(max / 2));
      output.textContent = "No samples to inspect.";
      canvas.onpointermove = null;
      canvas.onkeydown = null;
      return;
    }
    for (const [, color, key] of series) {
      ctx.strokeStyle = color;
      ctx.fillStyle = color;
      ctx.beginPath();
      let open = false;
      for (const row of rows) {
        if (row[key] == null) {
          open = false;
          continue;
        }
        const px = x(row);
        const py = y(row[key]);
        if (open) ctx.lineTo(px, py);
        else ctx.moveTo(px, py);
        ctx.fillRect(px - 1, py - 1, 2, 2);
        open = true;
      }
      ctx.stroke();
    }
    ctx.fillStyle = "#9ab1c2";
    ctx.fillText(rows[0].timestamp.slice(11, 19), padding.left, height - 3);
    if (end > start) ctx.fillText(rows.at(-1).timestamp.slice(11, 19), width - 60, height - 3);

    let index = rows.length - 1;
    function show(row) {
      const values = series.map(([label, , key]) => `${label} ${row[key] ?? "—"}`);
      output.textContent = `${row.timestamp.slice(11, 19)} UTC · ${row.simulation_mode ? "Simulation" : "Live"} · ${values.join(" · ")}`;
    }
    if (output.textContent === "No samples to inspect.") output.textContent = "Move over the chart to inspect a sample.";
    canvas.onpointermove = event => {
      index = rows.reduce((best, row, i) => Math.abs(x(row) - event.offsetX) < Math.abs(x(rows[best]) - event.offsetX) ? i : best, 0);
      show(rows[index]);
    };
    canvas.onkeydown = event => {
      if (!["ArrowLeft", "ArrowRight"].includes(event.key)) return;
      event.preventDefault();
      index = Math.max(0, Math.min(rows.length - 1, index + (event.key === "ArrowLeft" ? -1 : 1)));
      show(rows[index]);
    };
  }

  function sparkline(canvas, values, tone) {
    const view = context(canvas);
    if (!view || !values.length) return;
    const { ctx, width, height } = view;
    const max = Math.max(1, ...values);
    const color = tone === "safe" ? colors.normal : colors[tone] || "#00c8ff";
    ctx.strokeStyle = color;
    ctx.beginPath();
    values.forEach((value, i) => {
      const x = 2 + i * (width - 4) / Math.max(values.length - 1, 1);
      const y = height - 2 - value / max * (height - 4);
      if (i === 0) ctx.moveTo(x, y);
      else ctx.lineTo(x, y);
    });
    ctx.stroke();
    if (values.length === 1) {
      ctx.fillStyle = color;
      ctx.fillRect(2, height - 2 - values[0] / max * (height - 4), 2, 2);
    }
  }

  return { network, timeline, sparkline, series };
})();

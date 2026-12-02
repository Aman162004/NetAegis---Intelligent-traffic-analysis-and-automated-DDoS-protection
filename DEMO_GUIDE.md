# Ten-minute NetAegis demonstration

| Time | What to show |
| --- | --- |
| 0:00–1:00 | Run `./run_demo.sh` in Kali and open the displayed URL. Point out backend and WebSocket status, actual host resources, and the dry-run environment. |
| 1:00–2:30 | Open Simulation Lab. Run Normal Traffic for at least ten evaluations to initialize the EWMA baseline. Compare the traffic stream, source distribution and detector results. |
| 2:30–4:00 | Run TCP SYN Flood at intensity 2. Open the SOC view, select an observed source, and compare protocol, PPS, risk and mitigation. Change the timeline window and pause and resume the chart. |
| 4:00–5:30 | Open Incident Investigation. Filter by severity, open a recorded incident and compare its detection explanation, evidence and dry-run outcome. Export the JSON report. |
| 5:30–7:30 | Run High Defensive Workload. Open Defense Guardian while it runs. Explain the six DAI inputs and why this scenario can enter GUARDED. Compare synthetic Guardian pressure with measured host resources on the SOC page. |
| 7:30–8:30 | Run Post-Incident Recovery for three or more evaluations. Show the transition timeline and restoration progress. Transitions follow the calculated DAI and configured thresholds. |
| 8:30–9:30 | Open Performance Analytics. Explain how labeled simulation accuracy and false-positive rates are computed and identify historical latency and resource measurements. |
| 9:30–10:00 | Show the FastAPI docs and run `./stop_netaegis.sh` when finished. |

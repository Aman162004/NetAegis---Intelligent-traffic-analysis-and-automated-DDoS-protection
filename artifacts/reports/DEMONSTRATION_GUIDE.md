# Academic demonstration

1. Present the final report, then the confusion matrix. Explain the observation-window evaluation unit and the reason the benign UDP and TCP handshake traces are failures.
2. Show independent EWMA, entropy and DAI examples. Explain the difference between a DAI pressure proxy and actual measured CPU consumption.
3. Start the local dashboard with ./run_demo.sh. Run Normal Traffic, a synthetic detection scenario, High Defensive Workload, and Post-Incident Recovery. Show how the dashboard marks the inputs.
4. Display the namespace capture artifact and match the three protocol counts against an independent Ethernet reader. Explain the scoped kernel check and the private-address protection.
5. Compare B and C on the same traces. Use the paired confidence interval and realized dry-run action counts. Close with the service availability questions that require broader evaluation.

From the project directory run ./run_validation.sh to reproduce nonprivileged checks. Use --soak-seconds 900 for the stability run. The separate --isolated-network option requires explicit operator authorization.

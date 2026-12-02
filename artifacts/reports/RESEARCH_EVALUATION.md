# Comparative research evaluation

**Design.** 10 trace-paired repetitions per configuration, 2,720 processed windows including warm-up, pressure, cooldown and ablations. Each principal classification uses independently assigned synthetic truth. Variants share inputs, thresholds, ten-second windows, SQLite persistence, and machine. Profile order is randomized inside each repetition.

A uses cold EWMA and fixed protocol/volume thresholds. B enables EWMA with the Guardian adaptation disabled. C runs both. The original project comparison gave baseline and adaptive runs different synthetic queue conditions. This study assigns the same queue/resource inputs in each paired run.

| Profile | Windows | TP/TN/FP/FN | Accuracy | Precision | Recall | F1 | FPR | FNR | Specificity |
| --- | ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| A_static | 130 | 70/30/20/10 | 76.92% | 77.78% | 87.50% | 82.35% | 40.00% | 12.50% | 60.00% |
| B_statistical | 130 | 80/30/20/0 | 84.62% | 80.00% | 100.00% | 88.89% | 40.00% | 0.00% | 60.00% |
| C_guardian | 130 | 80/30/20/0 | 84.62% | 80.00% | 100.00% | 88.89% | 40.00% | 0.00% | 60.00% |

### Findings

- The statistical profile caught the moderate aggregate spike missed by the fixed profile. All profiles alerted on ordinary UDP and complete TCP handshakes. The synthetic reference labels were kept fixed.
- Guardian minus statistical CPU time per evaluated trace: **-13.362 (paired 95% interval -47.399 to 18.816) ms**. Paired process RSS difference: **0.029 (paired 95% interval 0.002 to 0.062) MiB**.
- Guardian minus statistical dry-run block decisions per trace: **-0.700 (paired 95% interval -0.900 to -0.400)**. Rate-policy decisions: **0.700 (paired 95% interval 0.400 to 0.900)**. Full evidence records: **0.000 (paired 95% interval 0.000 to 0.000)**.
- Median mitigation decision-processing time difference per trace: **0.003 (paired 95% interval -0.007 to 0.012) ms**. This measures pipeline compute, not kernel activation or attack onset.
- The evidence supports policy adaptation with the same classification outputs under the paired workload. A resource or service-availability advantage is not established. A dry-run block count is not a safety or security benefit by itself.

### Ablation results

| Comparison to C | C minus alternative mean dry-run blocks | C minus alternative mean recovery time (trace seconds) |
| --- | --- | --- |
| C_no_budget | -0.700 (paired 95% interval -0.900 to -0.400) | 0.000 (paired 95% interval 0.000 to 0.000) |
| C_no_alert_pressure | 0.000 (paired 95% interval 0.000 to 0.000) | 0.000 (paired 95% interval 0.000 to 0.000) |
| C_no_legacy | 0.000 (paired 95% interval 0.000 to 0.000) | 0.000 (paired 95% interval 0.000 to 0.000) |
| C_no_recovery_hysteresis | 0.000 (paired 95% interval 0.000 to 0.000) | 20.000 (paired 95% interval 20.000 to 20.000) |
| C_no_six_component_dai | -0.700 (paired 95% interval -0.900 to -0.400) | N/A |

Guardian recovery averaged 20.00 trace seconds from the first recovery sample. The no-six-component variant did not enter the corresponding recovery cohort in this workload; the two nonadaptive profiles do not have Guardian recovery.

Intervals use percentile bootstrap of ten paired repetition differences, 2,000 draws with a fixed seed. The observations are synthetic and related. ROC/PR curves would be descriptive for this narrow designed corpus, so they were omitted. Actual enforcement latency, service availability and success rate under abnormal traffic are N/A.

[Experimental setup](../experiments/experiment_config.json) · [Raw data](../experiments/raw_results.csv) · [Paired comparisons](../experiments/comparison_results.csv) · [Ablations](../experiments/ablation_results.csv) · [Confusion matrix](../charts/confusion_matrix.png)

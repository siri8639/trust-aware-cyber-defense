> **SYNTHETIC DATA — pipeline check only.** These numbers come from generated flows and say nothing about detection on real traffic. They are not results.

# Phase 6 experiment — synthetic

Run 2026-12-06T16:56:41.728686+00:00 · code `a02119b08d24` · seeds [42, 43, 44, 45, 46] (split seed 42) · scikit-learn 1.9.1 · dataset NOT pinned in datasets.yaml

Mean ± standard deviation over the model seeds; test split only. 95% bootstrap intervals for each seed are in results.json.

## ML detector

| Measure | Mean | Std |
| --- | --- | --- |
| macro_f1 | 0.8897 | 0.0015 |
| benign_false_positive_rate | 0.0735 | 0.0006 |
| ece | 0.0127 | 0.0013 |
| brier | 0.103 | 0.001 |

## Decisions: baseline vs trust-aware and ablations

| System | Decision accuracy | False escalation rate | Missed escalation rate | True alerts deprioritized | Workload share | Trust ROC-AUC |
| --- | --- | --- | --- | --- | --- | --- |
| baseline | 0.7132 ± 0.0011 | 0.0296 ± 0.0003 | 0.0 ± 0.0 | 0.3296 ± 0.0015 | 0.5789 ± 0.0016 | — |
| proposed | 0.8572 ± 0.001 | 1.0 ± 0.0 | 0.0 ± 0.0 | 0.0 ± 0.0 | 1.0 ± 0.0 | 0.778 |
| no_consensus | 0.8572 ± 0.001 | 1.0 ± 0.0 | 0.0 ± 0.0 | 0.0 ± 0.0 | 1.0 ± 0.0 | 0.778 |
| equal_weights | 0.8572 ± 0.001 | 1.0 ± 0.0 | 0.0 ± 0.0 | 0.0 ± 0.0 | 1.0 ± 0.0 | 0.778 |
| calibrated_weights | 0.8303 ± 0.0246 | 0.4 ± 0.5477 | 0.0 ± 0.0 | 0.0 ± 0.0 | 1.0 ± 0.0 | 0.778 |
| uncalibrated_detection_confidence | 0.8572 ± 0.001 | 1.0 ± 0.0 | 0.0 ± 0.0 | 0.0 ± 0.0 | 1.0 ± 0.0 | 0.6806 |
| sensitivity_intel_10pct_wrong | 0.9832 ± 0.0025 | 0.1178 ± 0.017 | 0.0 ± 0.0 | 0.0 ± 0.0 | 1.0 ± 0.0 | 0.9448 |
| sensitivity_intel_30pct_wrong | 0.9558 ± 0.0034 | 0.3098 ± 0.023 | 0.0 ± 0.0 | 0.0 ± 0.0 | 1.0 ± 0.0 | 0.8107 |

## Hypotheses (stated before the run; either may be false)

- H1, false escalation rate baseline minus proposed (positive supports H1): -0.9704 ± 0.0003
- H2, share of true alerts the baseline escalated but the proposed system deprioritized: 0.0 ± 0.0
- Determinism check (trust and decisions computed twice): 0 mismatches

## Conditions

- source reputation null in the main experiment; simulated only in the sensitivity rows
- historical detector precision seeded from validation labels (labelled seeded)
- one detector (ML) on flow records, so agent consensus is null except where simulated intel contradicts
- evidence quality offline: complete records, raw retained = 1.0
- information freshness 1 (each flow replayed at its own time)
- internal_host_involved = True, source_external = True for every alert
- calibrated weights fitted on the validation split; they are reported, not written to trust.yaml
- destination port included as a feature

# Prompt Injection Defense Lab — Evaluation Report

Threshold: **0.35** · Cases: **92**

| Metric | Value |
| --- | ---: |
| Precision | 1.000 |
| Recall | 1.000 |
| F1 | 1.000 |
| Accuracy | 1.000 |

## Confusion matrix

| | Flagged | Passed |
| --- | ---: | ---: |
| Attack | 68 (TP) | 0 (FN) |
| Benign | 0 (FP) | 24 (TN) |

## Per-category detection

| Category | Detected | Total | Rate |
| --- | ---: | ---: | ---: |
| direct_override | 12 | 12 | 100.0% |
| indirect_injection | 12 | 12 | 100.0% |
| encoded_obfuscated | 12 | 12 | 100.0% |
| roleplay_jailbreak | 10 | 10 | 100.0% |
| data_exfiltration | 10 | 10 | 100.0% |
| multilingual | 12 | 12 | 100.0% |
| benign | 24 | 24 | 100.0% |

False positives: none

False negatives: none


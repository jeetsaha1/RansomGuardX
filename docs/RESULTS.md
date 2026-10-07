# RansomGuard X: Results and Honest Evaluation

*Generated: 2026-10-07 08:00*

## 1. Window-Level Test Metrics (Calibrated Random Forest)

| Metric | Value |
|---|---:|
| **ROC-AUC** | 0.9918 |
| **PR-AUC** | 0.9932 |
| **Precision** | 0.9544 |
| **Recall** | 0.9654 |
| **F1 Score** | 0.9599 |
| **False Positives** | 317 |
| **False Negatives** | 238 |

## 2. Trace-Level Detection (Time-to-Detection)

- **Median time to High state (>=60%)**: 11 seconds
- **90th percentile detection time**: 12 seconds
- **Missed ransomware traces**: 0 out of 37

## 3. Stage Prediction Performance

*Weak-label derived targets: 0 = Normal, 1 = Pre-encryption, 2 = Encryption.*

**Confusion matrix (test-set ransomware only; rows = actual, columns = predicted):**

```text
[[   0    0    0]
 [  65  697  154]
 [  76  209 5677]]
```

- **Median lead time (Stage 1 -> Stage 2)**: 20 seconds
- **Early warning rate**: 12.4% of windows flagged before or during encryption

## 4. Honest Limits and Caveats

1. **No Stage 2 for `sdelete`**: The `sdelete` family (a secure-deletion tool, not cryptographic ransomware) never triggered the high-entropy encryption signal. It was excluded from Stage Model training.
2. **Weak labels**: Stage labels are derived heuristically from real entropy bursts (`ent_mean_w >= 5.0`), not human annotation. Benign tools such as Zip and Excel occasionally trigger `enc_signal=True`; this is documented as an expected false-positive source in the Live channel.
3. **Dataset era**: Models are trained on 2021-2022-era families, including GandCrab, Ryuk, and Sodinokibi. Performance on post-2022 families is not guaranteed.
4. **No live malware**: The ML engine is validated strictly on held-out recorded traces. No live malware was executed.

## 5. Data Integrity

- **Zero synthetic data**: All windows derive from 362 real RanSAP traces. No SMOTE or augmentation was used.
- **No data leakage**: Splitting was performed at trace level (approximately 60% train, 20% validation, and 20% test). Consecutive windows from the same trace never appear in both train and test sets.

## 6. Interpretation and Outstanding Evaluation Items

The calibrated risk model shows strong held-out window-level discrimination, and the trace-level result indicates that all 37 ransomware test traces reached the High state. These results support proceeding with replay/runtime integration, but they should not be interpreted as a guarantee of real-world ransomware detection.

The following items remain required for a complete implementation-plan evaluation:

- calibration/reliability curve;
- Logistic Regression and Decision Tree baseline metrics;
- leave-one-family-out results;
- risk-band distributions;
- entropy and overwrite/region ablation results;
- per-family risk and stage metrics;
- a definition and trace-level denominator for the early-warning rate;
- validation that the reported time-to-detection uses the runtime debounce/state machine rather than only raw model probabilities;
- benign false High/Critical alerts per hour;
- live-channel false-positive results from the required own benign baseline.
- exact raw-bin replay remains unavailable locally; replay uses the finalized
  feature rows produced by the Kaggle pipeline.
- NapierOne file-content classification and CIC-MalMem memory classification
  remain deferred under the documented cut line.

The Stage 1 -> Stage 2 result is based on weak, derived labels. It must therefore be reported as an evaluation of the labeling heuristic and classifier, not as human-verified ground truth.

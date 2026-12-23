# Stage-Label Human Verification Sample (`RGX-E1`)

**Requirement:** Blueprint Section 5.5 (`RGX-E1`) — *"Human-verified stage labels for a sample of traces are required before the stage model is used as corroboration."*  
**Runtime Gate:** `models/meta.json` sets `"stage_labels_human_verified": false`, so `RiskEngine` enforces `"stage_corroboration_allowed": false` and groups `risk_rf` + `stage_rf` as **one** entropy-dependent family (`ml_storage_entropy_group`).  
**Source Sample:** `docs/reports/stage_label_sample.json` (12 held-out `test` traces: 9 ransomware + 3 benign).

---

## 1. Sampled Traces for Human Inspection

| Family | Trace Label | Windows | Stage-2 Heuristic Onset (`bin`) | Weak Label Counts (`0/1/2/-1`) | `stage_rf` Predicted Counts | Mean `hi_ent_frac_w` (Pre / Enc) | Mean `n_w_sum` | Mean `overwrite` | Review Status |
|---|---|---:|---:|---|---|---|---:|---:|---|
| `aescrypt` | ransomware | 101 | `None` | `1: 101` | `0: 67, 1: 34` | `0.999 / —` | `1,810.4` | `0.0202` | `PENDING_HUMAN_REVIEW` |
| `cerber` | ransomware | 177 | `None` | `1: 177` | `1: 157, 2: 20` | `0.171 / —` | `6,853.0` | `0.1972` | `PENDING_HUMAN_REVIEW` |
| `darkside` | ransomware | 312 | `70` | `1: 61, 2: 251` | `1: 136, 2: 176` | `0.312 / 0.667` | `23,622.1` | `0.1702` | `PENDING_HUMAN_REVIEW` |
| `gandcrab4` | ransomware | 291 | `93` | `1: 84, 2: 207` | `1: 127, 2: 164` | `0.242 / 0.738` | `55,632.2` | `0.6626` | `PENDING_HUMAN_REVIEW` |
| `ryuk` | ransomware | 199 | `110` | `1: 101, 2: 98` | `1: 101, 2: 98` | `0.333 / 0.933` | `72,301.6` | `0.0134` | `PENDING_HUMAN_REVIEW` |
| `sdelete` | ransomware | 87 | `None` | `-1: 87` *(excluded)* | `1: 31, 2: 56` | `— / —` | `93,888.7` | `0.0877` | `PENDING_HUMAN_REVIEW` |
| `sodinokibi` | ransomware | 192 | `32` | `1: 23, 2: 169` | `0: 6, 1: 29, 2: 157` | `0.102 / 0.540` | `44,842.3` | `0.0186` | `PENDING_HUMAN_REVIEW` |
| `teslacrypt` | ransomware | 98 | `16` | `1: 7, 2: 91` | `1: 8, 2: 90` | `1.000 / 1.000` | `21,026.3` | `0.9044` | `PENDING_HUMAN_REVIEW` |
| `wannacry` | ransomware | 123 | `9` | `2: 123` | `2: 123` | `— / 0.953` | `174,495.7` | `0.0069` | `PENDING_HUMAN_REVIEW` |
| `excel` | benign | 152 | `None` | `0: 152` | `0: 152` | `— / —` | `1,348.4` | `0.0036` | `PENDING_HUMAN_REVIEW` |
| `firefox` | benign | 191 | `None` | `0: 191` | `0: 174, 1: 10, 2: 7` | `— / —` | `1,832.0` | `0.0025` | `PENDING_HUMAN_REVIEW` |
| `zip` | benign | 97 | `None` | `0: 97` | `0: 97` | `— / —` | `21,559.7` | `0.0002` | `PENDING_HUMAN_REVIEW` |

---

## 2. Automated Observations Flagged for Reviewer Attention

1. **`aescrypt` false pre-encryption label:** `hi_ent_frac_w` averages `0.999`, yet `n_w_sum` (`1,810.4`) is below the global ransomware median `P50`, so the heuristic kept all `101` bins in Stage 1 (`Pre-encryption`) and `stage_rf` misclassified `67` bins as `0` (`Normal`).
2. **`firefox` benign stage leakage:** `stage_rf` predicted `10` Stage-1 and `7` Stage-2 windows inside a benign Firefox trace (`extra_win2008r2-250gb-ssd_Firefox_Firefox-20210714_21-42-43_ata_write`).
3. **`sdelete` non-cryptographic tool:** Excluded from `stage_rf` training (`stage_label = -1`), yet `stage_rf` predicts `56` Stage-2 and `31` Stage-1 windows due to high write volume (`mean_n_w_sum = 93,888.7`).
4. **Conclusion:** Keeping `stage_labels_human_verified: false` (and `stage_corroboration_allowed: false`) until a human analyst audits these trace timelines and refines the stage-labeling criteria satisfies `RGX-E1`.

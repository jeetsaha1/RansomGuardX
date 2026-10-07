# RansomGuard X — Complete 5-Day Implementation Plan (Real-Data Only)

> **Purpose of this file:** a person who has never seen the project can follow this document from an empty folder to a working, demo-ready prototype in 5 days. Nothing else is needed.
> **Hard rule of this plan:** no synthetic data. Every row used for training, evaluation, or demo comes from a public dataset or from real activity recorded on your own machine. No random telemetry generators, no SMOTE, no simulated attack scripts.

---

## 0. Read this first: honest ground rules

### 0.1 What "no synthetic" means in this plan
| Allowed | Not allowed |
|---|---|
| Public datasets recorded from real ransomware and real benign software (RanSAP, RanSMAP, CIC-MalMem-2022, NapierOne) | `random`/`numpy.random` generated telemetry |
| Real telemetry recorded on your own laptop (benign baseline, 2+ hours) | A "simulator" that ramps up fake file changes |
| **Replaying** recorded real traces second-by-second through the live pipeline | Oversampling (SMOTE), GAN or augmentation to create new rows |
| Weak labels *derived* from real recorded signals (documented in §5.3) | Hand-made labels |

The "controlled simulator" in the original PDF is replaced by a **Replay Engine** that streams real recorded ransomware and benign traces at 1×–20× speed. To an audience it looks identical (risk climbing in real time), and every number on the dashboard is real.

### 0.2 Three honest limits (state them in your pitch; judges respect this)
1. **No dataset has everything the PDF lists.** RanSAP records disk I/O at the hypervisor level (sector, read/write, size, entropy). It has **no file names, extensions, folders or process IDs**. So file-rename, extension-change and honeypot signals cannot be learned from it. They are implemented in a separate **Live Host channel** using real Watchdog/psutil events (§6.3), as rules, and are labelled "rule-based" on the dashboard, not "ML".
2. **No live malware is executed.** The ML engine is validated on held-out recorded ransomware traces. The Live Host channel is validated on your own real benign usage (false-positive rate) and, optionally, on real encryption done by a legitimate tool (§9.4).
3. **Datasets are 2021-2022 era** (e.g., Conti, Maze, Pysa, Ako, Shade in CIC-MalMem; the RanSAP family list is in its README). Newer families (LockBit 3.0, BlackCat) are absent. Say this openly.

### 0.3 Scope reconciliation (original PDF → real-data implementation)
| Original module | Real-data implementation | Source of truth | Label on dashboard |
|---|---|---|---|
| 1 Background monitoring | Live Host collector (Watchdog + psutil) as a Windows background process; Replay Engine for dataset traces | your machine / RanSAP | "LIVE" or "REPLAY: trace-id" |
| 2 File/folder risk scoring | Live: per-folder risk from real events. Replay: **disk-region risk** (sector ranges bucketed in 1 GiB regions, the real-data analogue of folders) | Watchdog / RanSAP LBA | "Folder" (live) / "Disk region" (replay) |
| 3 ML risk prediction | Random Forest + probability calibration on RanSAP windows | RanSAP | "ML" |
| 4 Risk trajectory | Slope of smoothed risk over last 10 s → Stable / Increasing / Rapid | derived | "Derived" |
| 5 Early-stage prediction | Second Random Forest: Normal / Pre-encryption / Encryption, weak labels derived from real entropy bursts | RanSAP | "ML (weak labels)" |
| 6 Explainability | SHAP TreeExplainer (fallback: importance × z-score vs real benign baseline) | model | "Explained" |
| 7 Safe isolation | Reversible: quarantine folder with manifest + `psutil.suspend()` on allow-listed process; dry-run default; in Replay mode the action is recorded against the replayed entity | live host | "Simulated" in replay, "Executed" in live |
| 8 Dashboard | Streamlit + Plotly, polls FastAPI every second | — | — |
| Honeypot interaction | Live only: decoy files watched by Watchdog (rule-based, hard override) | live host | "Rule" |
| Process anomaly | Live: per-process write-rate ranking (psutil). Separate tab: **CIC-MalMem-2022 memory-snapshot classifier**, shown as an independent evidence stream (NOT time-aligned or fused with RanSAP) | psutil / CIC-MalMem | "Independent" |
| Antivirus positioning | Incident JSON + optional `MpCmdRun.exe` custom scan of quarantined path (dry-run by default) | — | "Handoff" |

---

## 1. Datasets (download on Day 0/1 — verify each link and licence first)

> I could not open the download pages from where this plan was written. The existence of each dataset below was confirmed in the literature, but **confirm the URL, file layout, size and licence yourself before Day 1 ends.** Record what you find in `docs/DATA_NOTES.md`.

| # | Dataset | What it is | Used for | Where to get it |
|---|---|---|---|---|
| D1 | **RanSAP** (Hirano & Kobayashi) | Storage access patterns of real ransomware and benign software, captured by a thin hypervisor: per-I/O read/write, sector, size and entropy, as CSV | **Core ML risk model, trajectory, stage model, replay** | GitHub `manabu-hirano/RanSAP` (search the name; the paper "RanSAP: An open dataset of ransomware storage access patterns for training machine learning models", Forensic Science International: Digital Investigation, 2022) |
| D2 | **RanSMAP** (same authors, successor) | Storage **and memory** access patterns, 11,820 traces, 24 ransomware families plus benign | Optional: extra traces/families for leave-one-family-out testing | GitHub `manabu-hirano/RanSMAP` |
| D3 | **CIC-MalMem-2022** (Canadian Institute for Cybersecurity) | 58,596 memory-dump records (29,298 benign / 29,298 malicious; ransomware families Conti, Maze, Pysa, Ako, Shade) with 55 features | Independent memory-snapshot classifier tab | `unb.ca/cic/datasets/malmem-2022.html` (also mirrored on Kaggle) |
| D4 | **NapierOne** (Edinburgh Napier) | ~500k real files across 44 file types, including high-entropy (compressed/archive) files and ransomware-related examples | Train the "looks-encrypted" file-content classifier used by the Live channel | Edinburgh Napier dataset page; paper "NapierOne: A modern mixed file data set alternative to Govdocs1" |
| D5 | **Your own benign baseline** | 2+ hours of Watchdog + psutil events on your laptop doing normal work | Live channel false-positive calibration | You record it (Day 1, §4.5) |
| fallback | Govdocs1 (real documents) | Benign real files only, no encrypted examples | Only if NapierOne is unobtainable; then drop the file classifier and keep the header-magic + entropy rule | digitalcorpora.org |

### 1.1 Integrity warnings (put these in the README)
- One paper describing CIC-MalMem-2022 reports that its **benign class was oversampled with SMOTE** by the dataset authors. Check the dataset README. If you must claim "zero synthetic content", either exclude D3 or state this caveat next to the D3 tab. We do not add any oversampling ourselves; we use `class_weight` instead.
- Use `GroupKFold` split by **trace**, never by window; consecutive windows from one trace are almost identical, and window-level splits leak and inflate results.

### 1.2 Day-0 verification checklist (30 minutes)
- [ ] Each dataset URL opens; licence permits research/hackathon use; citation text copied to `docs/CITATIONS.md`
- [ ] Total download size known; disk has 2× that free
- [ ] RanSAP README read: list of ransomware families, benign applications, how many traces, trace length, CSV columns, units of `size` (bytes or sectors), entropy range (expected 0–8)
- [ ] Decide trace subset (see §4.2 budget rule)

---

## 2. Architecture

```
                 ┌─────────────── REPLAY CHANNEL (ML) ───────────────┐
 RanSAP trace ─► │ Replay Engine → 1 s bins → FeatureBuilder → RF risk │─┐
 (real, held-out)│                          └→ Stage RF                │ │
                 └──────────────────────────────────────────────────────┘ │
                                                                          ▼
                 ┌────────── LIVE HOST CHANNEL (rules + file model) ──┐  Risk Engine
 Watchdog+psutil►│ 1 s bins → folder risk, entropy/magic check,        │─► (EMA smoothing,
 + honeypots     │ honeypot override, per-process write rate           │   state machine,
                 └──────────────────────────────────────────────────────┘   trajectory,
                                                                          explanations)
 CIC-MalMem rows ► Memory Snapshot Classifier (independent tab) ─────────┐     │
                                                                          │     ▼
                                              SQLite ◄── FastAPI (REST + /ws) ──► Streamlit dashboard
                                                 ▲                │
                                                 └── Response Engine (quarantine / suspend / handoff)
```

**Key design rule — one feature code path.** `FeatureBuilder` (§4.4) is a streaming class used **both** to build the training table and at inference. This removes train/serve skew, the most common reason hackathon demos disagree with their reported metrics.

### 2.1 Tech stack (as in the PDF, plus small additions)
Python 3.11, pandas, numpy, scikit-learn, shap, watchdog, psutil, fastapi, uvicorn, websockets, streamlit, plotly, sqlite3 (stdlib), pyyaml, joblib, `filetype` (magic-byte detection), pytest. Docker optional (P2). Do not use Kafka, React, PostgreSQL.

### 2.2 Repository layout (create exactly this)
```
ransomguard-x/
├── README.md
├── requirements.txt
├── config.yaml
├── docs/ {DATA_NOTES.md, CITATIONS.md, RESULTS.md, DEMO_SCRIPT.md}
├── data/
│   ├── raw/        {ransap/, ransmap/, cicmalmem/, napierone_subset/, own_baseline/}
│   ├── interim/    (per-trace 1 s bin parquet files)
│   └── processed/  (train/val/test tables, split manifests)
├── models/         (risk_rf.joblib, stage_rf.joblib, file_clf.joblib, memsnap_rf.joblib, meta.json)
├── src/
│   ├── common/ {config.py, schema.py, db.py}
│   ├── data/   {load_ransap.py, build_bins.py, build_features.py, labels.py, load_malmem.py, load_napier.py}
│   ├── features/ feature_builder.py
│   ├── train/  {train_risk.py, train_stage.py, train_file_clf.py, train_memsnap.py, evaluate.py, tune_trajectory.py}
│   ├── runtime/ {risk_engine.py, replay.py, live_collector.py, explain.py}
│   ├── response/ {isolate.py, defender_handoff.py}
│   ├── api/ main.py
│   └── dashboard/ app.py
├── tests/
└── scripts/ {run_agent.bat, run_all.ps1, record_baseline.py}
```

### 2.3 Environment setup (Day 0/1, 30 minutes)
```bash
python -m venv .venv && source .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install pandas numpy pyarrow scikit-learn shap watchdog psutil fastapi "uvicorn[standard]" \
            websockets streamlit plotly pyyaml joblib filetype pytest requests
git init && git add . && git commit -m "skeleton"
```
The **Live channel needs Windows** (the PDF targets Windows Defender). The training/replay/dashboard parts run on any OS. If your demo laptop is not Windows, the Live channel still works (Watchdog/psutil are cross-platform); only the Defender handoff is Windows-specific.

### 2.4 `config.yaml` (single source of tunable numbers)
```yaml
bins: {step_s: 1.0, window_bins: 10, carry_read_bins: 3, granule_sectors: 8, region_sectors: 2097152}
features: {hi_entropy_threshold: 7.0}
risk: {ema_alpha: 0.3, states: {normal: 0, suspicious: 30, high: 60, critical: 80}, escalate_after_bins: 3, deescalate_after_bins: 5}
trajectory: {slope_window: 10, increasing_slope: 1.0, rapid_slope: 4.0}   # %-points per second, TUNE on validation (§5.6)
critical_rule: {risk_min: 80, consecutive_bins: 3, stage_prob_min: 0.5}
response: {dry_run: true, quarantine_dir: "C:/RansomGuardX/quarantine", allowlist_procs: ["explorer.exe","System","python.exe"]}
live: {watch_paths: ["C:/Users/<you>/RG_Watch"], honeypots_per_folder: 2}
```

---

## 3. Day-by-day overview (solo ≈ 10–12 h/day; with 2 people split Track A = data/ML, Track B = runtime/API/dashboard)

| Day | Date | Goal | Exit criterion |
|---|---|---|---|
| 1 | Wed 7 Oct | Data in hand, understood, binned, features, labels, own baseline recording started | `data/processed/*.parquet` exist; split manifest committed; baseline recorder running |
| 2 | Thu 8 Oct | All models trained and evaluated honestly | `docs/RESULTS.md` has metrics tables; `models/*.joblib` saved |
| 3 | Fri 9 Oct | Runtime: Replay Engine, Risk Engine, Live collector, API, SQLite | `curl /state` shows risk moving during a replay |
| 4 | Sat 10 Oct | Response engine, dashboard, explainability, stage prediction in UI | Full demo flow works end-to-end in REPLAY mode |
| 5 | Sun 11 Oct | Live channel proof, hardening, rehearsal, backup video, slides | Demo run 3× without error; freeze at T-2h |

**Cut lines if you fall behind** (cut in this order): SHAP → CIC-MalMem tab → WebSocket (keep polling) → Defender handoff → live per-process ranking. Never cut: Replay, ML risk, dashboard, isolation, honest metrics.

---

## 4. DAY 1 — Data engineering

### 4.1 Download and inspect (hours 0–2)
1. Clone/download D1 (RanSAP). Put under `data/raw/ransap/`. Do **not** edit raw files.
2. Write `docs/DATA_NOTES.md` answering: how many traces per ransomware family and per benign app; CSV columns; time unit; size unit; entropy range; whether any trace metadata marks the moment ransomware started; whether encrypted-drive variants exist.
3. Open three traces in pandas (`head`, `describe`, plot writes/sec and mean entropy over time) — one benign, two ransomware. Confirm ransomware shows bursts of high-entropy writes.
4. Create `src/data/load_ransap.py` with one function that maps the real column names to the canonical schema:

```python
# canonical schema used everywhere: ts (float seconds), op ('R'|'W'), lba (int sector), size (int bytes), entropy (float 0-8)
COLMAP = {"<real time col>": "ts", "<real io type col>": "op", "<real sector col>": "lba",
          "<real size col>": "size", "<real entropy col>": "entropy"}   # fill after §4.1.3

def read_trace(path, chunksize=2_000_000):
    for chunk in pd.read_csv(path, chunksize=chunksize):
        chunk = chunk.rename(columns=COLMAP)[list(COLMAP.values())]
        chunk["op"] = chunk["op"].map(OP_MAP)          # e.g. {"Read":"R","Write":"W"} — match the real values
        yield chunk
```

### 4.2 Trace budget rule (5 days is short)
- Build a table `trace_manifest.csv`: `trace_id, path, label (benign|ransomware), family_or_app, n_events, duration_s`.
- Keep **all ransomware traces** and an **equal number of benign traces**, covering every benign application listed in the dataset.
- If a trace is huge, cap it at its first 15 minutes (the ransomware starts at the beginning, so you keep the attack). Document the cap.
- If total processing exceeds ~3 hours, subsample *traces* (never rows), stratified by family.

### 4.3 Per-second bins (hours 2–5) — `src/data/build_bins.py`
Collapse each trace into 1-second bins, carrying over a short memory of recently read sectors so "overwrite" (read-then-write of the same data, a ransomware hallmark) can be measured.

```python
import numpy as np, pandas as pd
from collections import deque

def trace_to_bins(df, step=1.0, carry=3, gran=8, region=2_097_152, hi_thr=7.0):
    df = df.sort_values("ts").reset_index(drop=True)
    t0 = df.ts.iloc[0]
    df["bin"] = ((df.ts - t0) // step).astype(int)
    df["gran"] = df.lba // gran                  # 8 sectors = 4 KiB granule (start sector only; documented approximation)
    df["region"] = df.lba // region              # 2_097_152 sectors = 1 GiB
    rows, read_hist = [], deque(maxlen=carry)
    n_bins = int(df.bin.max()) + 1
    groups = {b: g for b, g in df.groupby("bin")}
    for b in range(n_bins):                       # iterate ALL bins so idle seconds become zero rows
        g = groups.get(b)
        if g is None:
            rows.append(dict(bin=b, n_r=0, n_w=0, bytes_r=0, bytes_w=0, ent_mean=0.0, ent_max=0.0,
                             hi_ent_frac=0.0, overwrite=0.0, uniq_w=0, top_region=0.0, top_region_id=-1, seq=0.0))
            read_hist.append(set()); continue
        r, w = g[g.op == "R"], g[g.op == "W"]
        rg = set(r.gran.unique())
        recent = set().union(*read_hist, rg) if read_hist else rg
        ow = float(w.gran.isin(recent).mean()) if len(w) else 0.0
        if len(w):
            vc = w.region.value_counts()
            top_share, top_id = float(vc.iloc[0] / len(w)), int(vc.index[0])
            seq = float((w.lba.diff().abs().fillna(0) <= (w["size"].shift().fillna(0) / 512 + 1)).mean())
            ent_mean, ent_max = float(w.entropy.mean()), float(w.entropy.max())
            hi = float((w.entropy >= hi_thr).mean())
        else:
            top_share, top_id, seq, ent_mean, ent_max, hi = 0.0, -1, 0.0, 0.0, 0.0, 0.0
        rows.append(dict(bin=b, n_r=len(r), n_w=len(w), bytes_r=int(r["size"].sum()), bytes_w=int(w["size"].sum()),
                         ent_mean=ent_mean, ent_max=ent_max, hi_ent_frac=hi, overwrite=ow,
                         uniq_w=int(w.gran.nunique()), top_region=top_share, top_region_id=top_id, seq=seq))
        read_hist.append(rg)
    return pd.DataFrame(rows)
```
Write each trace's bins to `data/interim/<trace_id>.parquet`. Process traces in parallel with `concurrent.futures.ProcessPoolExecutor`. Unit-test on a tiny hand-checked 10-row real excerpt (copy of real rows, not invented ones).

### 4.4 Streaming FeatureBuilder (hours 5–7) — `src/features/feature_builder.py`
```python
from collections import deque
import numpy as np

FEATURES = ["n_r_sum","n_w_sum","bytes_w_sum","w_r_ratio","ent_mean_w","ent_max_w","hi_ent_frac_w",
            "overwrite_mean","uniq_w_sum","top_region_mean","seq_mean",
            "d_nw_rate","d_hi_ent","d_overwrite"]

class FeatureBuilder:
    """push(bin_dict) -> feature dict (or None until warm). Same code for training and runtime."""
    def __init__(self, window=10):
        self.W, self.buf = window, deque(maxlen=window)
    def push(self, b):
        self.buf.append(b)
        if len(self.buf) < self.W: return None
        a = list(self.buf)
        s = lambda k: float(np.sum([x[k] for x in a])); m = lambda k: float(np.mean([x[k] for x in a]))
        w_tot = max(s("n_w_sum") if False else sum(x["n_w"] for x in a), 1)
        # weight entropy/hi-entropy by write counts so quiet seconds do not dilute bursts
        wm = lambda k: sum(x[k]*x["n_w"] for x in a) / w_tot
        first, last = a[: self.W//2], a[self.W//2:]
        rate = lambda xs: np.mean([x["n_w"] for x in xs])
        hi = lambda xs: np.mean([x["hi_ent_frac"] for x in xs])
        ov = lambda xs: np.mean([x["overwrite"] for x in xs])
        return {
            "n_r_sum": s("n_r"), "n_w_sum": sum(x["n_w"] for x in a), "bytes_w_sum": s("bytes_w"),
            "w_r_ratio": sum(x["n_w"] for x in a) / (s("n_r") + 1.0),
            "ent_mean_w": wm("ent_mean"), "ent_max_w": max(x["ent_max"] for x in a), "hi_ent_frac_w": wm("hi_ent_frac"),
            "overwrite_mean": wm("overwrite"), "uniq_w_sum": s("uniq_w"),
            "top_region_mean": wm("top_region"), "seq_mean": wm("seq"),
            "d_nw_rate": rate(last) - rate(first), "d_hi_ent": hi(last) - hi(first), "d_overwrite": ov(last) - ov(first),
        }
```
(Clean up the one placeholder expression `s("n_w_sum") if False else …` when you implement — it exists only to show that `n_w` must be summed from raw bins.)

`src/data/build_features.py`: for every trace parquet, create a fresh `FeatureBuilder`, push bins in order, collect rows → `data/processed/features_all.parquet` with columns `trace_id, bin, label, family, top_region_id, <FEATURES>`.

### 4.5 Record your own benign baseline (start now, runs in background for ≥ 2 h across Day 1–2)
`scripts/record_baseline.py` writes real 1-second Live-channel bins (§6.3 schema) to `data/raw/own_baseline/*.parquet` while you browse, code, copy files, zip things, install updates. Include at least one realistic heavy-benign action (large file copy, compressing a folder with 7-Zip or Windows "Send to → Compressed folder", a Git clone). These are exactly the false-positive traps. This recording is the only way to measure Live-channel false positives honestly.

### 4.6 Labels (hours 7–9) — `src/data/labels.py`
**Binary risk label** (for the Risk RF): a window is `1` if it belongs to a ransomware trace and is at or after the start of ransomware activity in that trace; `0` for every window of every benign trace.
- If the dataset gives an exact start time, use it.
- Otherwise use trace start. Because ransomware traces begin at launch, windows during early idle seconds may have almost no writes. To avoid labelling idle windows as ransomware, drop windows with `n_w_sum == 0 and n_r_sum == 0` from training (both classes), and log how many were dropped.

**Stage label** (for the Stage RF) — weak labels derived only from real signals, rule written once in `labels.py` and documented:
- `0 = Normal`: all windows of benign traces.
- For ransomware traces, compute per-window `enc_signal = hi_ent_frac_w ≥ 0.5 and n_w_sum ≥ P50 of ransomware write counts`.
  - `2 = Encryption`: windows from the first window where `enc_signal` stays true for ≥ 5 consecutive bins, to the end.
  - `1 = Pre-encryption`: ransomware-trace windows before that point that are not idle (reconnaissance/reading/key setup period).
- Report how many windows of each stage exist per family. If a family never reaches stage 2, exclude it from stage-model training and say so.
- **Caveat to state publicly:** stage labels are weak/derived, not human-annotated.

### 4.7 Split manifest (hour 9)
Create `data/processed/split_manifest.csv` with `trace_id, split` using trace-level assignment: ~60% train, 20% validation (also used for calibration and threshold tuning), 20% test. Stratify by family; **make sure every ransomware family has at least one trace in test if it has ≥ 3 traces**. Hold out the test set; never look at it until Day 2 final evaluation, and choose the **replay demo traces from the test set** only.

Commit the manifest.

---

## 5. DAY 2 — Models and honest evaluation

### 5.1 Risk model — `src/train/train_risk.py`
```python
from sklearn.ensemble import RandomForestClassifier
from sklearn.calibration import CalibratedClassifierCV
from sklearn.frozen import FrozenEstimator        # sklearn >= 1.6; else CalibratedClassifierCV(cv="prefit")
import joblib

rf = RandomForestClassifier(n_estimators=300, min_samples_leaf=5, max_features="sqrt",
                            class_weight="balanced_subsample", n_jobs=-1, random_state=42)
rf.fit(Xtr, ytr)                                        # train traces only
cal = CalibratedClassifierCV(FrozenEstimator(rf), method="isotonic").fit(Xval, yval)   # validation traces only
joblib.dump({"rf": rf, "cal": cal, "features": FEATURES}, "models/risk_rf.joblib")
```
Why calibrate: raw RF probabilities are not true probabilities; the dashboard shows a percentage, so it should mean something. Show the calibration (reliability) curve in `RESULTS.md`.

Risk % = `100 × cal.predict_proba(x)[:,1]`, then EMA-smoothed at runtime (§6.1).

### 5.2 Baselines for credibility (30 min)
Train also: logistic regression (scaled) and a single decision tree. Report all three. A judge will ask "why Random Forest?" — the answer is your table.

### 5.3 Stage model — `src/train/train_stage.py`
Multiclass RF on the same features **plus** two runtime-derived fields (`risk_ema`, `risk_slope`) computed by replaying the risk model over training traces. Train on train traces, evaluate on test. Also compute, from real training data, `median_lead_time_s` = median seconds between first stage-1 window and first stage-2 window per family. This number powers the dashboard text "encryption expected within ~N s".

### 5.4 Evaluation protocol — `src/train/evaluate.py` (report ALL of these)
1. **Window-level on test traces:** ROC-AUC, PR-AUC, precision, recall, F1, confusion matrix.
2. **Trace-level detection:** for each test ransomware trace, *time-to-detection* = seconds from trace start to first bin where the runtime state machine reaches High (≥60). Report median, p90 and the number of missed traces.
3. **False alarms:** over all benign test traces, report false High/Critical alerts **per hour of benign activity**.
4. **Leave-one-family-out:** retrain with one ransomware family excluded, test on it. This is the honest "unseen ransomware" number. It will be lower than the main score; report it anyway.
5. **Per-band behaviour:** share of benign and ransomware windows falling in each risk band (Normal/Suspicious/High/Critical).
6. **Ablation:** drop the entropy features, then drop overwrite/region features, and show the metric change (supports the explainability story).
7. **Stage model:** confusion matrix, and "early-warning rate" = fraction of ransomware test traces where stage 1 was flagged before stage 2 began.
Save everything to `docs/RESULTS.md` and figures to `docs/figures/`.

### 5.5 Explainability — `src/runtime/explain.py`
Global: `rf.feature_importances_` bar chart.
Local, per second (P1):
```python
import shap, numpy as np
expl = shap.TreeExplainer(rf)
def local_contrib(x_row):                      # x_row: 1×n DataFrame
    sv = expl.shap_values(x_row)
    sv1 = sv[1] if isinstance(sv, list) else sv[..., 1]     # handle both shap output layouts
    pairs = sorted(zip(FEATURES, sv1[0]), key=lambda t: -abs(t[1]))
    return [(f, float(v)) for f, v in pairs[:5]]
```
Human text map (config): `hi_ent_frac_w` → "High-entropy (encryption-like) writes", `overwrite_mean` → "Overwriting recently read data", `d_nw_rate` → "Write rate rising", `top_region_mean` → "Writes concentrated in one disk region", `n_w_sum` → "Burst of write operations", etc.
**Fallback if SHAP is slow/broken (P0 explanation):** contribution = `importance[f] × clip(z, 0, 5)` where `z = (x[f] − μ_benign[f]) / σ_benign[f]` using benign **training** statistics saved in `meta.json`.

### 5.6 Trajectory thresholds — `src/train/tune_trajectory.py`
Run the risk model + EMA over **validation** traces. Compute slope of risk over the last 10 s (least-squares). Pick:
- `increasing_slope` = 95th percentile of slope on benign validation traces (so benign rarely triggers "Increasing"),
- `rapid_slope` = median slope across the first 30 s of High-state ransomware validation windows.
Write both into `config.yaml` and note them in `RESULTS.md`.

### 5.7 File-content classifier (Live channel) — `src/train/train_file_clf.py`
1. From NapierOne, sample ~200 files per file type (cap total at ~10k files). Label groups: `plain/structured` vs `random-looking` (encrypted + naturally high-entropy compressed). Use the dataset's own folder/labels; do not generate encrypted files yourself.
2. Features per file (first 64 KiB): Shannon entropy, chi-square statistic, serial correlation coefficient, Monte-Carlo π error, byte-histogram flatness, `is_known_compressed_extension`, `magic_matches_extension` (via `filetype`).
3. Train a small RF; report accuracy **separately for naturally high-entropy benign types** (zip, jpg, mp4, docx) — that is where naive entropy thresholds fail.
4. Runtime rule that actually drives alerts: **magic bytes no longer match the extension AND content is random-looking** → "encrypted-looking file". This is robust even if the classifier is weak.
5. If NapierOne has no encrypted examples, skip step 1–3 and ship only the rule.

### 5.8 Memory-snapshot classifier (independent tab) — `src/train/train_memsnap.py`
Load CIC-MalMem-2022 CSV, drop non-feature columns, binary target (benign vs malicious) and ransomware-vs-rest. Split by **file/family** if the dataset exposes it (the dataset has 100–200 dumps per executable, so random row splits leak); otherwise note that scores may be optimistic. Train RF; report per-family recall for Conti/Maze/Pysa/Ako/Shade. Dashboard tab replays real test rows one per second. **Do not fuse this with RanSAP** (different machines, different times) — it is shown as separate evidence.

### 5.9 Day-2 exit checklist
- [ ] `models/*.joblib` + `meta.json` (feature list, benign μ/σ, thresholds, median lead time, dataset versions, git hash)
- [ ] `RESULTS.md` has items 1–7 of §5.4 with real numbers (even unflattering ones)
- [ ] Demo trace shortlist: 2 ransomware traces from different families + 1 heavy-benign trace, all from the test split, with their risk curves pre-checked

---

## 6. DAY 3 — Runtime

### 6.1 Risk Engine — `src/runtime/risk_engine.py`
One class consumed by both channels.
```python
class RiskEngine:
    def __init__(self, cfg, risk_model, stage_model):
        self.ema, self.hist, self.state, self.up, self.down = 0.0, [], "Normal", 0, 0
    def update(self, feat_row, ts, entity):
        raw = 100 * self.cal.predict_proba(feat_row)[0, 1]
        self.ema = cfg.alpha * raw + (1 - cfg.alpha) * self.ema
        self.hist.append(self.ema)
        slope = lstsq_slope(self.hist[-cfg.slope_window:])
        traj = "Rapid" if slope >= cfg.rapid else "Increasing" if slope >= cfg.inc else "Stable"
        target = band(self.ema)                                   # Normal/Suspicious/High/Critical by 30/60/80
        # debounce: escalate only after N consecutive bins at/above target; de-escalate after M below
        ...
        stage_probs = self.stage.predict_proba(feat_row + [self.ema, slope])[0]
        critical = (self.ema >= 80 and consecutive_critical >= 3 and stage_probs[1] + stage_probs[2] >= 0.5)
        return dict(ts=ts, entity=entity, raw=raw, risk=self.ema, state=self.state,
                    trajectory=traj, slope=slope, stage=argmax_stage, stage_probs=stage_probs,
                    explanation=local_contrib(feat_row), recommend_isolation=critical)
```
Unit tests (`tests/test_risk_engine.py`): state never jumps Normal→Critical in one bin; de-escalation needs hysteresis; same input sequence gives same output.

### 6.2 Replay Engine — `src/runtime/replay.py` (replaces the PDF's simulator)
- Input: `trace_id`, `speed` (1, 5, 10, 20). Loads that trace's interim bins (§4.3) from the **test split only**.
- Every `step / speed` seconds, pushes the next bin through a fresh `FeatureBuilder` → `RiskEngine.update` → DB + broadcast.
- Disk-region risk: for each bin, attribute risk to `top_region_id`; keep a decaying per-region score (`score = 0.8·score + 0.2·risk` for the region that received the writes) and expose the top 5 regions as "affected assets (disk regions)". Present region IDs as "Disk region #k (≈ GiB offset)".
- Always attach `source="REPLAY"`, `trace_id`, and the true label **hidden** from the UI until the replay ends (then reveal "Ground truth: <family>" — this is a strong credibility moment).
- Provide `start`, `pause`, `stop`, `seek` controls.

### 6.3 Live Host channel — `src/runtime/live_collector.py`
Runs as a background agent (`scripts/run_agent.bat` registered in Task Scheduler "At log on" for the real "starts after startup" behaviour). Per 1-second bin collects real events:
- **Watchdog** on `live.watch_paths` (recursive): counts of created / modified / deleted / moved files per folder, extension changes in moves, count of new extensions seen.
- **File-content check** on modified files (sample up to 5 per second, first 64 KiB): entropy + magic-vs-extension check (§5.7). Produces `encrypted_looking_files` count.
- **Honeypots:** on startup, create `honeypots_per_folder` decoy files (ordinary names like `~budget_2024.xlsx`, content copied from real files in the watched folder) in each watched folder. Any modify/rename/delete event on them by a process other than the agent itself is a **hard signal**.
- **psutil:** system write bytes/s (`psutil.disk_io_counters`), top-5 processes by write bytes/s (`proc.io_counters()`), process names.

Live risk score (documented, rule-based — **not** ML, and labelled so):
```
live_risk = min(100,
    40·sat(files_modified_per_s / 20) + 25·sat(files_renamed_per_s / 10)
  + 20·sat(encrypted_looking_files_per_s / 3) + 10·sat(new_extensions_per_s / 5)
  + 5·sat(write_MBps / 50))
if honeypot_touched: live_risk = max(live_risk, 85)
sat(x) = min(x, 1)
```
Calibrate the denominators using the **own-baseline recording** (D5): set each so that the 99.9th percentile of your normal usage maps to < 0.5. Report live false positives per hour on your baseline in `RESULTS.md`. Folder risk = same formula applied to events within each folder → "affected assets" list. This feeds the same `RiskEngine` state machine (trajectory, states, debounce), using `live_risk` instead of the model probability. Stage text for live mode comes from rules: honeypot or encrypted-looking files rising → "Pre-encryption/Encryption".

### 6.4 SQLite schema — `src/common/db.py`
```sql
CREATE TABLE windows(id INTEGER PRIMARY KEY, ts REAL, source TEXT, trace_id TEXT, entity TEXT,
  raw REAL, risk REAL, state TEXT, trajectory TEXT, slope REAL, stage TEXT, stage_probs TEXT, explanation TEXT);
CREATE TABLE assets(ts REAL, source TEXT, trace_id TEXT, asset TEXT, score REAL);
CREATE TABLE incidents(id INTEGER PRIMARY KEY, opened_ts REAL, closed_ts REAL, source TEXT, trace_id TEXT,
  peak_risk REAL, first_high_ts REAL, first_critical_ts REAL, stage_at_action TEXT, status TEXT);
CREATE TABLE actions(id INTEGER PRIMARY KEY, incident_id INT, ts REAL, kind TEXT, target TEXT,
  mode TEXT, result TEXT, reversible INT, manifest_path TEXT);
```
Enable WAL (`PRAGMA journal_mode=WAL`) so the API and the writer don't block each other.

### 6.5 FastAPI — `src/api/main.py`
| Endpoint | Purpose |
|---|---|
| `GET /state` | latest window, state, trajectory, stage, top assets, active incident |
| `GET /history?n=300` | last n windows for charts |
| `GET /incidents`, `GET /incidents/{id}/timeline` | incident record |
| `POST /replay/start {trace_id, speed}` / `/replay/pause` / `/replay/stop` | replay control |
| `GET /traces` | available demo traces (test split) |
| `POST /response/isolate {incident_id}` / `POST /response/release {incident_id}` | response actions (§7) |
| `GET /memsnap/next` | next real CIC-MalMem test row with prediction |
| `WS /ws` | pushes every new window/incident as JSON |
Run: `uvicorn src.api.main:app --port 8000`. A single background `asyncio` task owns the active source (replay or live) so there is exactly one writer.

### 6.6 Day-3 exit checklist
- [ ] `POST /replay/start` on a ransomware test trace → `/state` risk climbs to ≥ 80 and `/state` on a benign trace stays < 30
- [ ] Live agent runs 30 min on your machine with no crash and no High alerts during normal work
- [ ] Unit tests pass (`pytest -q`)
- [ ] Commit + tag `day3`

---

## 7. DAY 4 — Response engine and dashboard

### 7.1 Response Engine — `src/response/isolate.py`
Safety principles (write them into the module docstring and README):
1. **Dry-run by default** (`response.dry_run: true`). Real actions require explicit `--live-response` flag *and* a dashboard confirmation click.
2. **Reversible only**: nothing is deleted or overwritten. Files are *moved* to quarantine with a manifest; processes are *suspended*, not killed.
3. **Allow-list**: never touch PID 0/4, system processes, the agent itself, the API, or names in `allowlist_procs`.
4. **Every action is logged** to `actions` with `mode` ∈ {SIMULATED, DRY_RUN, EXECUTED} and a manifest path.

```python
def quarantine_files(paths, incident_id, cfg):
    manifest = {"incident": incident_id, "ts": time.time(), "items": []}
    for p in paths:
        dest = Path(cfg.quarantine_dir) / f"inc{incident_id}" / (hashlib.sha256(p.encode()).hexdigest()[:12] + "_" + Path(p).name)
        if cfg.dry_run: manifest["items"].append({"src": p, "dst": str(dest), "mode": "DRY_RUN"}); continue
        dest.parent.mkdir(parents=True, exist_ok=True); shutil.move(p, dest)
        manifest["items"].append({"src": p, "dst": str(dest), "mode": "EXECUTED"})
    write_json(manifest_path(incident_id), manifest); return manifest

def suspend_process(pid, cfg):            # psutil.Process(pid).suspend(); release uses .resume()
    ...
def release(incident_id): ...             # move files back per manifest, resume suspended PIDs
```
- **Replay mode:** there is no real process or file to isolate (the trace came from a hypervisor). The action is recorded as `SIMULATED` against the replayed entity ("trace R-07 / disk region #3"), the dashboard shows the incident closing, and the replay's *remaining* risk is **not** altered (do not fake risk going down; instead show "Containment triggered at t = N s; X% of the recorded encryption activity had not yet happened at that moment" using the real remaining bins). That "damage avoided" figure is real, computed from the recorded trace.
- **Live mode:** target = honeypot-touching process + files in the highest-risk folder flagged encrypted-looking. Executes only with the live-response flag.

### 7.2 Windows Defender hand-off (P2) — `src/response/defender_handoff.py`
Write `incident_<id>.json` (time, top assets, top process, risk, stage). Optionally build and print (dry-run) the command
`"%ProgramFiles%\Windows Defender\MpCmdRun.exe" -Scan -ScanType 3 -File "<quarantined path>"`.
Run it only on Windows, only with the live-response flag, and verify that the flags work on your Defender version first. Present it as "prioritised hand-off to the existing antivirus", exactly as the PDF positions it.

### 7.3 Dashboard — `src/dashboard/app.py` (Streamlit + Plotly)
Auto-refresh every second with `st.fragment(run_every="1s")` polling `GET /state` and `/history` (more robust than a Streamlit WebSocket client; `/ws` remains available for other clients).

Layout (top → bottom):
1. **Header strip:** source badge (`LIVE` / `REPLAY · R-07`), big risk % gauge (Plotly indicator) coloured by band, state badge (Normal/Suspicious/High/Critical), trajectory arrow (Stable →, Increasing ↗, Rapid ⇈).
2. **Risk timeline:** line chart of risk % with band shading and a marker where trajectory turned "Rapid" and where containment happened.
3. **Why this score (XAI):** horizontal bar chart of top-5 contributing factors with the plain-English labels; tiny caption "model: Random Forest, explained with SHAP".
4. **Attack stage panel:** three-step progress (Normal → Pre-encryption → Encryption) with probabilities, and text *"Next stage likely: Encryption within ~N s"* (N from `median_lead_time_s`) shown only when stage 1 prob > 0.5.
5. **Affected assets:** table of top 5 folders (live) or disk regions (replay) with risk %, bar fill.
6. **Response panel:** recommended action, buttons *Isolate* / *Release*, mode chip (SIMULATED / DRY-RUN / EXECUTED).
7. **Incident timeline:** table from `/incidents/{id}/timeline` (first Suspicious, first High, first Critical, action time, final state).
8. **Sidebar:** trace picker (test split), speed slider (1–20×), Start/Pause/Stop; link to model metrics page.
Extra tabs: **Model Evidence** (RESULTS.md numbers, calibration curve, LOFO table), **Memory Snapshot (CIC-MalMem)** with the "independent evidence" banner, **Data & Limits** (datasets, citations, the three honest limits).

### 7.4 Day-4 exit checklist
- [ ] Full flow in REPLAY with a ransomware test trace: green → Suspicious → High (trajectory warning, region prioritised) → pre-encryption warning → Critical → Isolate (SIMULATED) → incident timeline + ground-truth reveal
- [ ] Benign trace (including the heavy-benign one) never reaches Critical
- [ ] Dry-run quarantine on the Live channel produces a manifest, and `release` works
- [ ] Tag `day4`

---

## 8. DAY 5 — Prove it, harden it, present it

### 8.1 Morning: integration and hardening (4 h)
- Run each of the 3 demo traces end-to-end 3× each; log time-to-detection; make sure results are identical across runs (determinism).
- Failure handling: API down → dashboard shows banner instead of crashing; DB locked → retry; replay finishes → clear "Replay complete" state.
- Run `pytest`, then `ruff`/`black` if time permits. Remove dead code.
- Write `README.md` (what it is, install, 3-command quick start, honest limits, citations).

### 8.2 Live proof (2 h)
1. Record a 30-minute **live false-positive run** during normal work with the agent running; copy the stats into `RESULTS.md`.
2. **Honeypot live demo (real event, not synthetic):** the presenter opens and edits a honeypot file by hand → the Live channel jumps to ≥ 85, the dashboard shows "Rule: honeypot interaction".
3. **Optional real-encryption check:** copy ~200 *real* NapierOne files into the watched folder and encrypt them with a legitimate tool (e.g., 7-Zip AES per-file or `gpg`) while the agent runs. This is **real file encryption by a real tool**, not malware and not generated telemetry. Report it as "benign encryption tool, similar I/O pattern", never as ransomware. Do this only on throw-away copies.

### 8.3 Afternoon: rehearsal and backup (3 h)
- Rehearse the demo script (§9) with a timer; target 5 minutes.
- **Record a screen-capture backup video** of a perfect run. If the laptop fails on stage, play it.
- Pre-warm: start API, dashboard, agent 10 minutes before; pre-load the 3 traces.
- Freeze code at T-2 h. Only README/slides after that.

---

## 9. Demo script (5 minutes, mirrors the PDF demo flow)

| Time | Action | What the audience sees | Say |
|---|---|---|---|
| 0:00 | Start agent (already running at login) | Green state, source = LIVE | "It starts with the machine and watches in the background." |
| 0:30 | Switch to Replay → benign heavy-copy trace | Risk stays < 30 despite heavy writes | "Heavy but normal activity does not alarm it." |
| 1:00 | Replay a **real ransomware recording** (test split, family hidden), 10× | Risk climbs, disk-region table fills | "This is a recorded trace of real ransomware, not a simulation." |
| 2:00 | Point to XAI panel and trajectory | "High-entropy writes", "Overwriting recently read data", trajectory ⇈ | "It tells you *why*, and how fast it's moving." |
| 2:45 | Stage panel flips to Pre-encryption | "Encryption likely within ~N s" | "This is the early warning." |
| 3:30 | Critical → click **Isolate** | SIMULATED isolation; "X% of the recorded encryption had not happened yet" | "We computed that from the real remaining recording." |
| 4:00 | Reveal ground truth + incident timeline | "Family: …", timeline table | "Time-to-detection and false alarms per hour are in the Evidence tab." |
| 4:30 | (Live) edit the honeypot file | LIVE risk ≥ 85, rule badge | "On a real host, decoy interaction is an instant red flag." |
| 5:00 | Limits slide | 3 honest limits | "Complement to Defender, not a replacement." |

---

## 10. Hour-by-hour schedule

**Day 1 (Wed 7 Oct):** 10:30 Day-0 verification + downloads start → 11:30 inspect RanSAP, write DATA_NOTES, start baseline recorder → 13:30 loader + manifest → 15:00 build_bins on all traces (parallel) → 17:30 FeatureBuilder + features table → 19:30 labels + split manifest → 21:00 commit, sanity plots.
**Day 2 (Thu 8 Oct):** 09:00 train/calibrate Risk RF + baselines → 11:00 stage labels & Stage RF → 13:00 evaluation items 1–7 → 15:30 LOFO + ablation → 17:00 SHAP + trajectory tuning → 18:30 NapierOne file classifier (or fallback rule) → 20:00 CIC-MalMem classifier → 21:30 RESULTS.md + save artifacts.
**Day 3 (Fri 9 Oct):** 09:00 RiskEngine + tests → 11:30 Replay Engine → 13:30 SQLite + FastAPI → 16:00 Live collector + honeypots → 18:30 live risk calibration on baseline → 20:30 integration checks.
**Day 4 (Sat 10 Oct):** 09:00 Response Engine + manifests → 11:00 Dashboard core (gauge, timeline, XAI, assets) → 14:30 Stage panel, response panel, incident timeline → 17:00 Evidence/Memory/Limits tabs → 19:00 end-to-end replay runs → 20:30 fixes.
**Day 5 (Sun 11 Oct):** 09:00 hardening → 11:00 live proof runs → 13:30 README + RESULTS finalisation → 15:00 rehearsal ×3 + backup video → 17:00 freeze → slides.

---

## 11. Likely judge questions and honest answers
- **"Is this real ransomware?"** The ML engine runs on recorded traces of real ransomware (RanSAP). We did not execute malware; held-out traces are replayed through the live pipeline.
- **"Isn't a replay a simulation?"** It is a replay of recorded real behaviour; no values are generated. Ground truth is revealed at the end.
- **"Why no folders/renames in the ML model?"** The dataset is hypervisor-level storage I/O; it has no file paths. We use disk regions in replay; file/rename/honeypot signals are in the live rule-based channel.
- **"How does it do on unseen families?"** Leave-one-family-out table in the Evidence tab.
- **"False positives?"** Per-hour figures on benign traces (ML) and on our own 2-hour+ baseline (Live).
- **"Does it replace Defender?"** No; it prioritises targets and hands off to it.

---

## 12. Risk register
| Risk | Likelihood | Mitigation |
|---|---|---|
| Dataset download slow/large | High | Start download first thing; trace-level subsampling rule (§4.2) |
| RanSAP column semantics unclear | Medium | Day-0 README read; plot sanity checks; adapt `COLMAP` |
| Window labels noisy (idle ransomware start) | Medium | Drop idle windows; report counts; trace-level metrics |
| Stage 2 not reached in some families | Medium | Exclude from stage training; document |
| Great scores that are leakage | Medium | Trace-level splits; LOFO; ablation; never touch test early |
| SHAP too slow | Medium | Importance × z-score fallback |
| Live alerts during normal use | Medium | Calibrate on baseline; debounce; honeypot rule is the only hard override |
| Stage fails during demo | Low-Med | Backup video; pre-warmed processes; replay is deterministic |
| Someone asks about post-2022 malware | High | State dataset era limit up front |

---

## 13. Definition of done
- [ ] One command (`scripts/run_all.ps1`) starts API + dashboard (+ live agent)
- [ ] All numbers on the dashboard trace back to a recorded trace or a real live event
- [ ] `RESULTS.md` contains: window metrics, time-to-detection, false alarms/hour, LOFO, ablation, calibration, stage confusion, live baseline FP
- [ ] Isolation is reversible and dry-run by default; `release` tested
- [ ] README lists datasets, citations, and the three honest limits
- [ ] Backup demo video recorded; git tag `final`

### 13.1 "No synthetic data" audit (run before submitting)
```bash
grep -rniE "np\.random|random\.(rand|choice|uniform|gauss)|SMOTE|imblearn|faker" src/ scripts/   # expect no hits
```
Also confirm: every model input row maps to a `trace_id` from the manifest or a baseline file; the only files created by the project are honeypots and (optionally) copies of real NapierOne files.

---

## 14. Quick-start commands (after everything is built)
```bash
python -m src.data.build_bins && python -m src.data.build_features
python -m src.train.train_risk && python -m src.train.train_stage && python -m src.train.evaluate
uvicorn src.api.main:app --port 8000 &
streamlit run src/dashboard/app.py
python -m src.runtime.live_collector --config config.yaml     # live channel
```

## 15. Citations to include (verify exact wording on each dataset page)
- Hirano M., Kobayashi R. — *RanSAP: An open dataset of ransomware storage access patterns for training machine learning models* (2022).
- Hirano M., Kobayashi R. — *RanSMAP: Open dataset of Ransomware Storage and Memory Access Patterns for creating deep learning based ransomware detectors*, Computers & Security.
- Carrier T., Victor P., Tekeoglu A., Lashkari A.H. — *Detecting Obfuscated Malware using Memory Feature Engineering*, ICISSP 2022 (CIC-MalMem-2022).
- NapierOne — *A modern mixed file data set alternative to Govdocs1* (Edinburgh Napier University).

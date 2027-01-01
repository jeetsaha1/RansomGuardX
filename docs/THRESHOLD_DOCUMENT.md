# RansomGuardX Threshold Document (`RGX-V1`)

**Owner (Draft):** Member 1 (Detection, ML & Evaluation Lead)  
**Custody & Gate Enforcement:** Member 4 (Platform, Security & Integration Lead)  
**Required Sign-Off:** All 4 Members (before Phase 2 starts — Blueprint Section 15.1)  
**Status:** **Phase 0 Draft** (Replay/offline baselines populated from `docs/reports/eval_rebuilt_report.json`; 2 h live baseline recorded in `docs/LIVE_BASELINE.md` and `P-02` calibrated)

---

## 1. Governance Rules (`RGX-V1`)

1. Numeric thresholds are derived from measured Phase 0 and Phase 1 baselines on documented hardware and workloads — never guessed in advance.
2. Every Phase 2–6 gate is evaluated against this document as **Met**, **Not met**, or **Waived** (with written justification and residual-risk statement).
3. Any change to thresholds after Phase 2 sign-off must be versioned and reviewed by all four members.

---

## 2. Threshold Table

| # | Metric | Unit | Phase 0 Measured Baseline | Target Pass Threshold (Sign-off before Phase 2) | Measurement Method & Test Set | Status |
|---:|---|---|---|---|---|---|
| 1 | Benign false alerts per endpoint-hour (**Live host**) | `alerts / endpoint-hour` | `0.0 / hr` (`0` debounced High/Critical in `7,200` windows / `2.00 h`; `write_mb p99.9 = 150.75 MB/s`, `live_risk p99.9 = 10.21`, `ema_risk p99.9 = 11.40`; `docs/LIVE_BASELINE.md`) | `<= 1.0` *(proposed draft; lock at 4-member sign-off)* | `scripts/record_baseline.py` + live collector on diverse benign workloads (copy, zip, git, browser, office) | Baseline Recorded |
| 2 | Benign false alerts per endpoint-hour (**Replay**) | `alerts / endpoint-hour` | `10.29 / hr` (`15` in `1.46 h`, `eval_rebuilt_report.json`) | `<= 2.0` *(proposed draft after `RGX-M1` recalibration)* | `evaluate.py` `state_machine_test` on 36 held-out benign RanSAP traces (`1.0 s` bin) | Baseline Recorded |
| 3 | Held-out ransomware recall (`per_trace`) | `traces detected / total` | `37 / 37` (`95% CI [0.9059, 1.0]`) | `>= 0.95` *(proposed draft; Wilson lower bound `>= 0.85`)* | `evaluate.py` `state_machine_test` on 37 held-out RanSAP test traces | Baseline Recorded |
| 4 | Unseen-family recall (`per_trace`, LOFO & RanSMAP) | `traces detected / total` | RanSAP LOFO: `8/9` `100%`, `aescrypt 6/8`; RanSMAP `original`: `80/80` (`LockBit/REvil/Conti` `10/10`), `conti_variants` `70/70`, `mix` `100/100` (zero-shot benign FPR `36.71%` / `68.44/hr`) | `>= 0.90` *(proposed draft with domain recalibration)* | `evaluate.py` `lofo` + `eval_ransmap_report.json` | Baseline Recorded |
| 5 | Detection latency to `High` (`1.0 s` bin) | `seconds` (median / p90) | `3.0 s / 3.0 s` post-warmup (`eval_rebuilt_report.json`) | `<= 5.0 s` median / `<= 10.0 s` p90 *(proposed draft)* | `evaluate.py` `state_machine_test` (`bin_width_s = 1.0`) | Baseline Recorded |
| 6 | Containment time budget (`T_contain`) & Approval time budget (`T_approve`) | `seconds` | *Pending Phase 1–3 sandbox timing* | `T_contain <= TBD s`, `T_approve <= TBD s` | Sandbox containment timing drills (Section 9.1.1) | Pending Phase 3 |
| 7 | Process attribution accuracy per class (`DIRECT_OS`, `TEMPORAL`, `REMOTE_SHARE`, `INJECTION_SUSPECTED`, `UNKNOWN`) | `% correct` & coverage `%` | *Pending Phase 1 OS telemetry adapter* | `>= TBD%` for `DIRECT_OS` | Controlled file-op attribution test suite (Member 2) | Pending Phase 1 |
| 8 | Event-loss rate & `P0` event preservation | `% lost` & `P0 drops` | *Pending Phase 1 priority queues* | `0` silent `P0` drops; visible blind state on overflow | Queue-saturation & disk-full overload tests (Member 2) | Pending Phase 1 |
| 9 | Agent CPU / RAM / Disk I/O resource budget | `% CPU`, `MB RAM`, `MB/s I/O` | *Pending Phase 1 live collector metrics* | `<= TBD% CPU`, `<= TBD MB RAM` | 2-hour benign + burst load benchmark (Member 2) | Pending Phase 1 |
| 10 | Recovery `RPO` / `RTO` & restore-drill hash-verification rate | `minutes`, `% verified` | *Pending Phase 3 recovery workflow* | `100%` hash verification on restored items; `RPO/RTO <= TBD` | Scheduled sandbox restore drills (Member 3) | Pending Phase 3 |
| 11 | Time to detect agent tampering | `seconds` | *Pending Phase 4 self-protection* | `<= TBD s` (heartbeat / integrity alert) | Tamper tests: kill agent, alter audit, replay policy, swap model (Members 2 & 4) | Pending Phase 4 |
| 12 | Local explanation latency (`SHAP TreeExplainer`) | `ms / window` | `84.72 ms / window` (`shap_benchmark.json`) | `< 500 ms / window` (within `1.0 s` bin) | 100-window benchmark on target CPU | Baseline Recorded |

---

## 3. Member 4 Phase-Gate Custody Scorecard (`RGX-V1` / Section 6)

| Gate | Requirement Summary | Verification Reference | Member 4 Custody Status | Notes |
|---|---|---|---|---|
| Phase 0 Task 1 (`P-20`) | CI, `.gitignore`, tracked `.db`/`.pyc` removed | `.github/workflows/ci.yml` | **Met** | Clean checkout passes `unittest` & `compileall` |
| Phase 0 Task 2 (`P-09`) | Auth required on `/response/*`, `/live/*`, `/ws`; raw paths/PIDs rejected | `tests/test_platform_security.py` | **Met** | Verified `401`/`403`/`400` in CI |
| Phase 0 Task 4 (`P-06`) | `REPLAY` vs `LIVE` separation in DB & API | `tests/test_platform_security.py` | **Met** | `/state?source=LIVE` isolates channels |
| Phase 1–2 DB & UI (`P-21`, `RGX-U1`) | Additive `events`/`processes`/`evidence`/`users`/`audit_log` + dashboard badges | `tests/test_platform_security.py`, `src/dashboard/app.py` | **Met (Platform Ready)** | Live collector ingestion hooks await `member-2` merge |
| Phase 3 Security Slice (`RGX-S1`, `RGX-S2`) | 4 RBAC roles, MFA for `EXECUTED`, approver identity, server targets | `tests/test_platform_security.py` | **Met** | Dry-run safe default remains active |
| Phase 4 Tamper Controls (`RGX-S3`) | Hash-chained immutable audit, off-host forwarding, policy anti-rollback, signed models | `tests/test_platform_security.py` | **Met (Code Controls)** | Real OS service/watchdog tamper drill pending Phase 4 integration |
| Team Sign-Off (`RGX-V1`) | Final numeric thresholds locked across all 12 metrics | Rows #1–#12 above | **Pending Team Sign-Off** | Requires Member 1+2 Phase 1 baselines & all 4 signatures |

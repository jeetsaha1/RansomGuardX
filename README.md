# RansomGuard X

RansomGuard X is a ransomware-risk detection, investigation, and containment
prototype with two channels:

- **Replay**: runs the calibrated ML and stage models over held-out RanSAP test
  traces without executing malware.
- **Live**: watches configured folders and reports rule-based file, entropy,
  honeypot, and write-rate signals through the same risk state machine.

## Quick start

```powershell
.\.venv\Scripts\python.exe -m uvicorn src.api.main:app --host 127.0.0.1 --port 8000
# In a second terminal:
.\.venv\Scripts\python.exe -m streamlit run src\dashboard\app.py --server.port 8501
```

Or use `scripts\run_agent.bat` and `scripts\run_dashboard.bat` (auto-detects
`.venv\Scripts\python.exe`; override via `$env:RANSOMGUARD_PYTHON` if needed).

The API is available at `http://127.0.0.1:8000`; the dashboard is served by
Streamlit. Model artifacts live under `models/` (verified via
`models/checksums.sha256`), and processed replay data lives at
`data/processed/features_final.parquet`.

## Security & response safety

- Response is **dry-run by default** (`response.dry_run: true` in `config.yaml`).
- Sensitive routes (`/response/*`, `/incidents/*/isolate`, `/live/*`, `/ws`,
  and `/api/v1/audit` or endpoint management) require authentication and RBAC roles
  (`Analyst`, `Responder`, `Administrator`, `Read-only Auditor`).
- Containment routes enforce server-resolved targets from stored evidence (`RGX-S2`)
  and reject arbitrary caller-supplied paths or PIDs (`P-09`).
- Replay isolation is always `SIMULATED`. Live containment creates pre-action
  manifests with SHA-256 hashes and supports verified release/rollback (`P-10`, `P-11`).

## Tests

```powershell
python -m unittest discover -s tests -v
python -m compileall -q src scripts tests
```

## Honest limitations

- Local replay uses finalized feature rows because original raw RanSAP bins are
  not included in this repository distribution.
- Stage labels remain heuristic-derived (`stage_labels_human_verified: false`),
  so `risk_rf` and `stage_rf` are grouped as one entropy-dependent evidence family.
- Current replay models represent 2021-2022-era families (`eval_ransmap_report.json`
  and `docs/RESULTS.md` document cross-dataset domain shift).
- No live ransomware is executed.
- NapierOne file classification and CIC-MalMem memory classification remain
  deferred pending Phase 2 gate sign-off.

## Project Documentation & Contracts

- [Evaluation Results](docs/RESULTS.md)
- [Live Channel Baseline](docs/LIVE_BASELINE.md)
- [Live Feature Feasibility Study (`RGX-F1`)](docs/FEATURE_FEASIBILITY.md)
- [Threshold Document (`RGX-V1`)](docs/THRESHOLD_DOCUMENT.md)
- [Stage-Label Verification Sample (`RGX-E1`)](docs/STAGE_LABEL_VERIFICATION.md)
- [Canonical Event Schema v1](docs/CANONICAL_EVENT_SCHEMA_V1.md)
- [Policy Contract](docs/POLICY_CONTRACT.json) & [Playbook Contract](docs/PLAYBOOK_CONTRACT.json)
- [Threat Model (`RGX-T2`)](docs/THREAT_MODEL.md) & [Traceability Matrix (`RGX-C1`)](docs/TRACEABILITY_MATRIX.md)
- [Privacy & Data Retention (`RGX-T6`)](docs/PRIVACY_AND_RETENTION.md) & [Deployment Security (`RGX-T1`)](docs/DEPLOYMENT_SECURITY.md)
- [Member 1 Handoff](docs/MEMBER1_HANDOFF.md)

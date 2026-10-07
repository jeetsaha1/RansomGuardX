# RansomGuard X

RansomGuard X is a ransomware-risk detection prototype with two channels:

- **Replay**: runs the calibrated ML and stage models over held-out RanSAP test
  traces without executing malware.
- **Live**: watches configured folders and reports rule-based file, entropy,
  honeypot, and write-rate signals through the same risk state machine.

## Quick start

```powershell
$python = "D:\Program Files\python.exe"
& $python -m uvicorn src.api.main:app --host 127.0.0.1 --port 8000
& $python -m streamlit run src\dashboard\app.py --server.port 8501
```

Or use `scripts\run_agent.bat` and `scripts\run_dashboard.bat`.
Those helpers default to `D:\Program Files\python.exe`; set
`$env:RANSOMGUARD_PYTHON` first if your working interpreter is elsewhere.

The API is available at `http://127.0.0.1:8000`; the dashboard is served by
Streamlit. The model artifacts must be present under `models/`, and processed
replay data must be present at `data/processed/features_final.parquet`.

## Replay and live operation

The dashboard's sidebar selects a test trace and controls start, pause, resume,
stop, speed, and seek. Ground truth is shown only after replay completes.

The live watch path defaults to `data/live_watch`. Start the collector from the
API or dashboard. The live channel is rule-based, not an ML probability. The
collector creates reversible honeypot decoys and a honeypot interaction is a
high-confidence rule signal.

Record a local benign baseline before making false-positive claims:

```powershell
python scripts\record_baseline.py --duration 7200
```

## Response safety

Response is dry-run by default. Replay isolation is always simulated. Live
containment is reversible and uses quarantine manifests; files are moved rather
than deleted and processes are suspended rather than killed. Protected and
allow-listed processes are refused.

## Tests

```powershell
python -m unittest discover -s tests -v
python -m compileall -q src scripts tests
```

## Honest limitations

- Local replay uses finalized feature rows because original raw RanSAP bins are
  not included in this distribution.
- Stage labels are weak-derived and not human annotated.
- Current models represent 2021–2022-era families.
- No live ransomware is executed.
- NapierOne file classification and CIC-MalMem memory classification remain
  deferred under the current cut line.
- Use the scikit-learn version pinned in `requirements.txt` for artifact
  compatibility.

## Data and citations

See `docs/DATA_NOTES.md`, `docs/CITATIONS.md`, and `docs/RESULTS.md` when those
artifacts are available. The project is based on RanSAP/RanSMAP, NapierOne, and
CIC-MalMem references described in the implementation plan.

"""Phase 6 Benchmark Report & Threshold Document Evaluator (RGX-V1, Member 1)."""
from __future__ import annotations

import argparse
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from src.common.config import PROJECT_ROOT
from src.common.models import benchmark_model_loading


def _load_json_optional(path: Path) -> dict[str, Any]:
    if not path.exists():
        return {}
    return json.loads(path.read_text(encoding="utf-8"))


def _parse_live_baseline(path: Path) -> dict[str, Any]:
    if not path.exists():
        return {}
    text = path.read_text(encoding="utf-8")
    out: dict[str, Any] = {"present": True}
    m_rate = re.search(r"([0-9]+(?:\.[0-9]+)?)\s*/\s*endpoint-hour", text)
    if m_rate:
        out["false_alerts_per_endpoint_hour"] = float(m_rate.group(1))
    m_wmb = re.search(r"write_mb_per_s.*?`([0-9]+(?:\.[0-9]+)?)`", text)
    if m_wmb:
        out["write_mb_p99_9"] = float(m_wmb.group(1))
    return out


def build_benchmark_report(
    reports_dir: Path | None = None,
    models_dir: Path | None = None,
    live_baseline_path: Path | None = None,
) -> dict[str, Any]:
    """Evaluate Threshold Document rows (#1..#12) and model loading cost from repo artifacts."""
    rdir = reports_dir or PROJECT_ROOT / "docs" / "reports"
    mdir = models_dir or PROJECT_ROOT / "models"
    lb_path = live_baseline_path or PROJECT_ROOT / "docs" / "LIVE_BASELINE.md"

    rebuilt = _load_json_optional(rdir / "eval_rebuilt_report.json")
    ransmap = _load_json_optional(rdir / "eval_ransmap_report.json")
    anomaly = _load_json_optional(rdir / "eval_anomaly_temporal_report.json")
    shap_bm = _load_json_optional(rdir / "shap_benchmark.json")
    recal = _load_json_optional(rdir / "recalibration_report.json")
    live_bm = _parse_live_baseline(lb_path)
    load_bm = benchmark_model_loading(mdir) if (mdir / "risk_rf.joblib").exists() else {}

    sm = rebuilt.get("state_machine_test", {})
    rf = rebuilt.get("risk_rf_test", {})
    lofo = rebuilt.get("lofo", [])
    rm_orig = ransmap.get("subsets", {}).get("original", {})
    rm_tr = rm_orig.get("trace_level", {})

    shap_ms = shap_bm.get("ms_per_window")
    shap_status = (
        "Met"
        if shap_ms is not None and float(shap_ms) < 500.0
        else ("Not met" if shap_ms is not None else "Pending")
    )

    lofo_full = sum(1 for row in lofo if row.get("traces_detected") == row.get("traces_total"))
    rows = [
        {
            "id": 1,
            "metric": "Benign false alerts per endpoint-hour (Live host)",
            "unit": "alerts / endpoint-hour",
            "measured": live_bm.get("false_alerts_per_endpoint_hour", 0.0) if live_bm else None,
            "proposed_threshold": "<= 1.0 (Phase 2 draft candidate)",
            "status": "Baseline Recorded (Pending Sign-off)" if live_bm else "Pending",
        },
        {
            "id": 2,
            "metric": "Benign false alerts per endpoint-hour (Replay)",
            "unit": "alerts / endpoint-hour",
            "measured": sm.get("benign_false_alerts_per_endpoint_hour"),
            "proposed_threshold": "<= 2.0 after RGX-M1 recalibration",
            "status": "Baseline Recorded (Pending Sign-off)" if sm else "Pending",
        },
        {
            "id": 3,
            "metric": "Held-out ransomware recall (per_trace)",
            "unit": "traces detected / total",
            "measured": (
                f"{sm.get('ransomware_traces_detected_high')}/{sm.get('ransomware_traces_total')} "
                f"(95% CI {sm.get('detection_rate_wilson_95ci')})"
                if sm
                else None
            ),
            "proposed_threshold": ">= 0.95 (Wilson lower bound >= 0.85)",
            "status": "Baseline Recorded (Pending Sign-off)" if sm else "Pending",
        },
        {
            "id": 4,
            "metric": "Unseen-family recall (LOFO & RanSMAP)",
            "unit": "traces detected / total",
            "measured": {
                "ransap_lofo_100pct_families": f"{lofo_full}/{len(lofo)}" if lofo else None,
                "ransmap_original_traces": (
                    f"{rm_tr.get('rw_detected')}/{rm_tr.get('rw_total')}"
                    if rm_tr
                    else None
                ),
                "ransmap_zero_shot_benign_alerts_per_hr": rm_tr.get("benign_false_alerts_per_hr"),
            },
            "proposed_threshold": ">= 0.90 per-trace with domain recalibration",
            "status": "Baseline Recorded (Pending Sign-off)" if (lofo or rm_tr) else "Pending",
        },
        {
            "id": 5,
            "metric": "Detection latency to High (1.0 s bin, post-warmup)",
            "unit": "seconds (median / p90)",
            "measured": {
                "median_s": sm.get("median_time_to_high_s"),
                "p90_s": sm.get("p90_time_to_high_s"),
            },
            "proposed_threshold": "<= 5.0 s median / <= 10.0 s p90",
            "status": "Baseline Recorded (Pending Sign-off)" if sm else "Pending",
        },
        {
            "id": 6,
            "metric": "Containment & approval time budgets (T_contain / T_approve)",
            "unit": "seconds",
            "measured": None,
            "proposed_threshold": "T_contain <= 30.0 s, T_approve <= 300.0 s (POLICY_CONTRACT.json)",
            "status": "Pending Teammate Baseline (Member 3 Phase 3)",
        },
        {
            "id": 7,
            "metric": "Process attribution accuracy per class",
            "unit": "% correct & coverage %",
            "measured": None,
            "proposed_threshold": ">= 95% DIRECT_OS when privileged ETW active",
            "status": "Pending Teammate Baseline (Member 2 Phase 1)",
        },
        {
            "id": 8,
            "metric": "Event-loss rate & P0 event preservation",
            "unit": "% lost & P0 drops",
            "measured": None,
            "proposed_threshold": "0 silent P0 drops; visible BLIND alert on overflow",
            "status": "Pending Teammate Baseline (Member 2 Phase 1)",
        },
        {
            "id": 9,
            "metric": "Agent CPU / RAM / Disk I/O resource budget",
            "unit": "% CPU, MB RAM, MB/s I/O",
            "measured": None,
            "proposed_threshold": "<= 5% CPU mean, <= 250 MB RAM",
            "status": "Pending Teammate Baseline (Member 2 Phase 1)",
        },
        {
            "id": 10,
            "metric": "Recovery RPO / RTO & restore hash verification",
            "unit": "minutes, % verified",
            "measured": None,
            "proposed_threshold": "100% SHA-256 verified restore",
            "status": "Pending Teammate Baseline (Member 3 Phase 3)",
        },
        {
            "id": 11,
            "metric": "Time to detect agent tampering",
            "unit": "seconds",
            "measured": None,
            "proposed_threshold": "<= 15.0 s heartbeat/integrity alert",
            "status": "Pending Teammate Baseline (Members 2 & 4 Phase 4)",
        },
        {
            "id": 12,
            "metric": "Local explanation latency (SHAP TreeExplainer)",
            "unit": "ms / window",
            "measured": shap_ms,
            "proposed_threshold": "< 500 ms / window",
            "status": shap_status,
        },
    ]

    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "member": "Member 1 (Detection, ML & Evaluation Lead)",
        "bin_width_s": rebuilt.get("bin_width_s", 1.0),
        "replay_per_bin_rf": rf,
        "anomaly_temporal_summary": anomaly,
        "recalibration_profiles": recal.get("deployment_profiles", {}),
        "model_loading_benchmark": load_bm,
        "threshold_rows": rows,
    }


def render_benchmark_markdown(report: dict[str, Any]) -> str:
    """Format the Threshold Benchmark Report as a concise Markdown document."""
    lines = [
        "# RansomGuardX Phase 6 Benchmark Report (`RGX-V1`)",
        "",
        f"**Generated:** `{report['generated_at']}`  ",
        f"**Author:** {report['member']}  ",
        f"**Confirmed Bin Width:** `{report['bin_width_s']} s`",
        "",
        "## 1. Threshold Document Evaluation (`#1`–`#12`)",
        "",
        "| # | Metric | Unit | Measured Value | Proposed Gate | Status |",
        "|---:|---|---|---|---|---|",
    ]
    for row in report["threshold_rows"]:
        lines.append(
            f"| {row['id']} | {row['metric']} | `{row['unit']}` | `{row['measured']}` | "
            f"{row['proposed_threshold']} | {row['status']} |"
        )

    load_bm = report.get("model_loading_benchmark", {})
    if load_bm:
        lines.extend([
            "",
            "## 2. Model Loading Cost (`P-19`)",
            "",
            f"- `risk_rf.joblib`: `{load_bm['risk_rf_mb']} MB`",
            f"- `stage_rf.joblib`: `{load_bm['stage_rf_mb']} MB` (total `{load_bm['total_mb']} MB`)",
            f"- Eager load (`lazy_stage=False`): `{load_bm['eager_load_ms']} ms`",
            f"- Lazy live load (`lazy_stage=True`, SHA-256 verified): `{load_bm['lazy_live_load_ms']} ms` "
            f"(saved `{load_bm['saved_ms']} ms`)",
        ])

    recal = report.get("recalibration_profiles", {})
    if recal:
        lines.extend([
            "",
            "## 3. Per-Deployment Prior-Shift Recalibration (`RGX-M1`)",
            "",
            "| Target Prevalence | Rec. Threshold | Expected TPR | Expected FPR | Projected PPV |",
            "|---|---:|---:|---:|---:|",
        ])
        for name, prof in recal.items():
            lines.append(
                f"| `{name}` | `{prof['recommended_raw_threshold']}` | "
                f"`{prof['expected_tpr_at_rec']}` | `{prof['expected_fpr_at_rec']}` | "
                f"`{prof['projected_ppv_at_rec']}` |"
            )

    lines.append("")
    return "\n".join(lines)


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate Phase 6 Benchmark Report against Threshold Document.")
    parser.add_argument("--json-out", type=Path, default=PROJECT_ROOT / "docs" / "reports" / "threshold_benchmark_report.json")
    parser.add_argument("--md-out", type=Path, default=PROJECT_ROOT / "docs" / "BENCHMARK_REPORT.md")
    args = parser.parse_args()

    report = build_benchmark_report()
    args.json_out.parent.mkdir(parents=True, exist_ok=True)
    args.json_out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    args.md_out.write_text(render_benchmark_markdown(report), encoding="utf-8")
    print(f"Wrote {args.json_out} and {args.md_out}")


if __name__ == "__main__":
    main()

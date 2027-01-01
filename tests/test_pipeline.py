"""Unit tests for the restored Member 1 feature, binning, labeling, and training pipeline."""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

import numpy as np
import pandas as pd

from src.common.config import load_config
from src.common.models import ModelBundle
from src.data.build_bins import trace_to_bins
from src.data.labels import STAGE_LABEL_RULE, assign_labels, drop_idle_windows
from src.data.load_ransap import load_trace_pair
from src.features.feature_builder import FEATURES, SURVIVING_LIVE_FEATURES, FeatureBuilder
from src.features.fleet_features import FLEET_FEATURES, compute_fleet_features
from src.runtime.explain import LocalExplainer
from src.train.benchmark_report import build_benchmark_report
from src.train.evaluate import run_evaluation
from src.train.recalibrate import (
    adjust_prior_odds,
    evaluate_analyst_feedback,
    recalibrate_for_deployment,
)
from src.train.train_live import train_live_model
from src.train.train_risk import train_risk_models
from src.train.train_stage import train_stage_model


class PipelineTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.cfg = load_config()

    def test_feature_builder_schema_and_determinism(self) -> None:
        fb1 = FeatureBuilder(window=10)
        fb2 = FeatureBuilder(window=10)
        out1 = out2 = None
        for idx in range(12):
            row = {
                "n_r": 2, "n_w": 10 + idx, "bytes_w": 4096 * (10 + idx),
                "ent_mean": 7.4, "ent_max": 7.9, "hi_ent_frac": 0.8,
                "overwrite": 0.5, "uniq_w": 8, "top_region": 0.9, "seq": 0.7,
            }
            out1 = fb1.push(row)
            out2 = fb2.push(row)
            if idx < 9:
                self.assertIsNone(out1)
        assert out1 is not None and out2 is not None
        self.assertEqual(list(out1.keys()), FEATURES)
        self.assertEqual(out1, out2)
        self.assertAlmostEqual(out1["w_r_ratio"], out1["n_w_sum"] / (out1["n_r_sum"] + 1.0))

    def test_trace_to_bins_idle_zero_fill_and_overwrite_carry(self) -> None:
        # Read at t=0.1s on LBA 16; idle at t=1.x; write to same granule at t=2.2s.
        df = pd.DataFrame([
            {"ts": 100.1, "op": "R", "lba": 16, "size": 4096, "entropy": 0.0},
            {"ts": 102.2, "op": "W", "lba": 16, "size": 4096, "entropy": 7.6},
            {"ts": 102.3, "op": "W", "lba": 24, "size": 4096, "entropy": 7.8},
        ])
        bins = trace_to_bins(df, step_s=1.0, carry_read_bins=3, granule_sectors=8, region_sectors=2_097_152, hi_entropy_threshold=7.0)
        self.assertEqual(len(bins), 3)
        self.assertEqual(int(bins.iloc[1]["n_w"]), 0)
        self.assertEqual(int(bins.iloc[1]["n_r"]), 0)
        self.assertEqual(int(bins.iloc[2]["n_w"]), 2)
        self.assertAlmostEqual(float(bins.iloc[2]["overwrite"]), 0.5)
        self.assertAlmostEqual(float(bins.iloc[2]["hi_ent_frac"]), 1.0)

    def test_labels_drop_idle_and_align_stage_rule(self) -> None:
        rows = []
        # Benign trace
        for b in range(6):
            rows.append({
                "trace_id": "b1", "label_trace": "benign", "family": "firefox",
                "bin": b, "split": "train", "n_r_sum": 0.0, "n_w_sum": 5.0, "hi_ent_frac_w": 0.1,
            })
        # Ransomware trace reaching 5 consecutive high-entropy write windows
        for b in range(8):
            rows.append({
                "trace_id": "r1", "label_trace": "ransomware", "family": "ryuk",
                "bin": b, "split": "train", "n_r_sum": 0.0,
                "n_w_sum": 5.0 if b < 2 else 50.0,
                "hi_ent_frac_w": 0.1 if b < 2 else 0.9,
            })
        # SDelete excluded from stage training + one all-idle row dropped
        rows.append({
            "trace_id": "s1", "label_trace": "ransomware", "family": "sdelete",
            "bin": 0, "split": "train", "n_r_sum": 0.0, "n_w_sum": 20.0, "hi_ent_frac_w": 0.0,
        })
        rows.append({
            "trace_id": "idle1", "label_trace": "benign", "family": "excel",
            "bin": 0, "split": "train", "n_r_sum": 0.0, "n_w_sum": 0.0, "hi_ent_frac_w": 0.0,
        })

        active, dropped = drop_idle_windows(pd.DataFrame(rows))
        self.assertEqual(dropped, 1)
        labeled, _ = assign_labels(active, consecutive_bins=5)
        self.assertEqual(list(labeled[labeled["trace_id"] == "r1"].sort_values("bin")["stage_label"]), [1, 1, 2, 2, 2, 2, 2, 2])
        self.assertTrue((labeled[labeled["trace_id"] == "b1"]["stage_label"] == 0).all())
        self.assertEqual(int(labeled[labeled["trace_id"] == "s1"]["stage_label"].iloc[0]), -1)

    def test_train_and_evaluate_smoke(self) -> None:
        rng = np.random.default_rng(42)
        rows = []
        specs = [
            ("b_tr", "benign", "excel", "train", 0, 0),
            ("b_va", "benign", "firefox", "val", 0, 0),
            ("b_te", "benign", "zip", "test", 0, 0),
            ("r1_tr", "ransomware", "ryuk", "train", 1, 1),
            ("r2_tr", "ransomware", "cerber", "train", 1, 2),
            ("r1_va", "ransomware", "ryuk", "val", 1, 2),
            ("r2_va", "ransomware", "cerber", "val", 1, 2),
            ("r1_te", "ransomware", "ryuk", "test", 1, 2),
            ("r2_te", "ransomware", "cerber", "test", 1, 2),
        ]
        for tid, ltrace, fam, split, rlab, slab in specs:
            for b in range(12):
                is_rw = rlab == 1
                stage = 0 if not is_rw else (1 if b < 5 else slab)
                base = {f: float(rng.uniform(0, 1)) for f in FEATURES}
                base["n_w_sum"] = float(200 + b * 20 if is_rw else 5 + b)
                base["hi_ent_frac_w"] = float(0.9 if stage == 2 else 0.1)
                base["ent_max_w"] = float(7.8 if stage == 2 else 3.0)
                rows.append({
                    **base,
                    "trace_id": tid,
                    "label_trace": ltrace,
                    "family": fam,
                    "bin": b,
                    "top_region_id": 1,
                    "risk_label": rlab,
                    "stage_label": stage,
                    "stage_eligible": True,
                    "split": split,
                })
        df = pd.DataFrame(rows)
        with tempfile.TemporaryDirectory() as tmp:
            mdir = Path(tmp) / "models"
            train_risk_models(df, self.cfg, mdir, n_estimators=20)
            meta = train_stage_model(df, self.cfg, mdir, n_estimators=20)
            self.assertEqual(meta["stage_label_rule"], STAGE_LABEL_RULE)
            self.assertEqual(meta["bin_width_s"], 1.0)
            self.assertTrue((mdir / "checksums.sha256").exists())

            bundle = ModelBundle(mdir)
            self.assertEqual(bundle.features, FEATURES)

            report = run_evaluation(df, self.cfg, mdir, run_lofo=True, ablate_entropy=True)
            self.assertIn("risk_rf_test", report)
            self.assertIn("state_machine_test", report)
            self.assertIn("entropy_ablation_test", report)
            self.assertEqual(len(report["lofo"]), 2)
            # Check checksums file lists saved models
            checksums = (mdir / "checksums.sha256").read_text(encoding="utf-8")
            self.assertIn("risk_rf.joblib", checksums)
            self.assertIn("stage_rf.joblib", checksums)

    def test_load_trace_pair_4col_read_and_6col_write(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            read_csv = root / "ata_read.csv"
            write_csv = root / "ata_write.csv"
            read_csv.write_text("1600000000,100000000,128,4096\n", encoding="utf-8")
            write_csv.write_text("1600000001,200000000,128,4096,0.9,0\n", encoding="utf-8")
            df = load_trace_pair(write_csv, read_csv)
            self.assertEqual(list(df["op"]), ["R", "W"])
            self.assertAlmostEqual(float(df.iloc[0]["entropy"]), 0.0)
            self.assertAlmostEqual(float(df.iloc[1]["entropy"]), 7.2)

    def test_local_explainer_shap_and_fallback_traceability(self) -> None:
        models = ModelBundle()
        row = {name: 1.0 for name in models.features}
        row["n_w_sum"] = 12345.0
        shap_exp = LocalExplainer(models.rf, models.features, models.meta, use_shap=True).explain(row)
        self.assertEqual(shap_exp["method"], "shap.TreeExplainer")
        self.assertEqual(len(shap_exp["contributions"]), 5)
        for item in shap_exp["contributions"]:
            self.assertAlmostEqual(item["feature_value"], row[item["feature"]])

        fb_exp = LocalExplainer(models.rf, models.features, models.meta, use_shap=False).explain(row)
        self.assertEqual(fb_exp["method"], "importance_zscore_fallback")
        self.assertEqual(len(fb_exp["contributions"]), 5)
        for item in fb_exp["contributions"]:
            self.assertAlmostEqual(item["feature_value"], row[item["feature"]])

    def test_train_live_option_a_smoke(self) -> None:
        rng = np.random.default_rng(7)
        rows = []
        for idx in range(6):
            for is_rw in (0, 1):
                split = "train" if idx < 4 else ("val" if idx == 4 else "test")
                for b in range(10):
                    rows.append({
                        "trace_id": f"{'rw' if is_rw else 'ben'}_{idx}",
                        "bin": b,
                        "split": split,
                        "risk_label": is_rw,
                        "n_w_sum": float(300 + b * 10 if is_rw else 3 + rng.integers(0, 4)),
                        "bytes_w_sum": float(2_000_000 if is_rw else 8192),
                        "ent_mean_w": float(7.5 if is_rw else 4.0),
                        "ent_max_w": float(7.9 if is_rw else 5.0),
                        "hi_ent_frac_w": float(0.95 if is_rw else 0.05),
                        "d_nw_rate": float(20.0 if is_rw else 0.5),
                        "d_hi_ent": float(0.2 if is_rw else 0.0),
                    })
        df = pd.DataFrame(rows)
        with tempfile.TemporaryDirectory() as tmp:
            mdir = Path(tmp) / "live_models"
            res = train_live_model(df, self.cfg, mdir, n_estimators=20)
            self.assertTrue((mdir / "live_risk_rf.joblib").exists())
            self.assertTrue((mdir / "live_meta.json").exists())
            self.assertTrue((mdir / "live_checksums.sha256").exists())
            self.assertEqual(res["meta"]["feature_list"], SURVIVING_LIVE_FEATURES)
            self.assertEqual(res["meta"]["calibration_version"], str(self.cfg["live_risk"]["calibration_version"]))

    def test_recalibration_and_analyst_feedback_eval(self) -> None:
        probs = np.array([0.05, 0.12, 0.65, 0.72, 0.88, 0.96, 0.98, 0.99])
        y_true = np.array([0, 0, 0, 1, 1, 1, 1, 1])

        shifted = adjust_prior_odds(probs, source_prevalence=0.5, target_prevalence=0.001)
        self.assertTrue(np.all(shifted < probs))

        report = recalibrate_for_deployment(probs, y_true)
        self.assertIn("prevalence_0.001", report["deployment_profiles"])
        self.assertGreaterEqual(len(report["threshold_sweep"]), 3)

        feedback = [
            {"reviewer_label": 0, "predicted_prob": 0.65, "recalibrated_prob": 0.20},
            {"reviewer_label": 1, "predicted_prob": 0.40, "recalibrated_prob": 0.75},
            {"reviewer_label": 1, "predicted_prob": 0.92, "recalibrated_prob": 0.90},
        ]
        fb_res = evaluate_analyst_feedback(feedback, threshold=0.5)
        self.assertFalse(fb_res["retrained"])
        self.assertEqual(fb_res["reviewed_false_positives"], 1)
        self.assertEqual(fb_res["reviewed_missed_detections"], 1)
        self.assertEqual(fb_res["after_recalibration"]["reviewed_false_positives"], 0)
        self.assertEqual(fb_res["after_recalibration"]["reviewed_missed_detections"], 0)

    def test_fleet_analytics_features_and_benchmark_report(self) -> None:
        self.assertEqual(compute_fleet_features([])["active_hosts"], 0.0)
        fleet = compute_fleet_features([
            {
                "host_id": "h1",
                "ts": 100.0,
                "risk": 88.0,
                "state": "Critical",
                "trajectory": "Rapid",
                "hi_ent_frac_w": 0.9,
                "observed_extensions": [".locked"],
            },
            {
                "host_id": "h2",
                "ts": 130.0,
                "risk": 72.0,
                "state": "High",
                "trajectory": "Increasing",
                "hi_ent_frac_w": 0.8,
                "observed_extensions": [".locked"],
            },
            {
                "host_id": "h3",
                "ts": 135.0,
                "risk": 5.0,
                "state": "Normal",
                "trajectory": "Stable",
                "hi_ent_frac_w": 0.0,
            },
        ])
        self.assertEqual(list(fleet.keys()), FLEET_FEATURES)
        self.assertEqual(fleet["active_hosts"], 3.0)
        self.assertEqual(fleet["elevated_host_count"], 2.0)
        self.assertEqual(fleet["shared_new_extension_hosts"], 2.0)
        self.assertAlmostEqual(fleet["propagation_velocity_hosts_per_min"], 4.0)
        self.assertGreater(fleet["coordinated_outbreak_score"], 50.0)

        bench = build_benchmark_report()
        self.assertEqual(len(bench["threshold_rows"]), 12)
        self.assertGreater(bench["model_loading_benchmark"]["eager_load_ms"], 0.0)


if __name__ == "__main__":
    unittest.main()

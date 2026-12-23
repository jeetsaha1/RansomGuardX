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
from src.features.feature_builder import FEATURES, FeatureBuilder
from src.runtime.explain import LocalExplainer
from src.train.evaluate import run_evaluation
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


if __name__ == "__main__":
    unittest.main()

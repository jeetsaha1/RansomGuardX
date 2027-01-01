"""Live-vs-replay parity tests on the surviving feature contract (RGX-F1, Phase 1 prep)."""
from __future__ import annotations

import unittest

import pandas as pd

from src.common.event_schema import CanonicalEvent
from src.data.build_bins import trace_to_bins
from src.features.feature_builder import (
    SURVIVING_LIVE_FEATURES,
    FeatureBuilder,
    canonical_events_to_bin,
    extract_surviving_features,
    live_events_to_bin,
    live_feature_status,
)


class ParityTests(unittest.TestCase):
    def test_live_and_replay_surviving_feature_parity(self) -> None:
        """Equivalent write sequences must produce identical surviving features in both paths."""
        # 12 seconds of normalized write events (t, bytes, entropy)
        raw_events = []
        live_bins_events: list[list[dict[str, float | int]]] = [[] for _ in range(12)]
        canonical_bins_events: list[list[CanonicalEvent]] = [[] for _ in range(12)]
        for sec in range(12):
            for j in range(sec % 3 + 1):
                ent = 7.4 if (sec >= 6 and j % 2 == 0) else 4.2
                size = 4096 * (j + 1)
                raw_events.append({
                    "ts": 1000.0 + sec + 0.1 * j,
                    "op": "W",
                    "lba": 100 + sec * 16 + j * 8,
                    "size": size,
                    "entropy": ent,
                })
                live_bins_events[sec].append({"bytes": size, "entropy": ent})
                canonical_bins_events[sec].append(
                    CanonicalEvent(
                        event_type="file_modified",
                        source_adapter="watchdog_fallback",
                        endpoint_id="ep-test",
                        host_id="host-test",
                        event_time=1000.0 + sec + 0.1 * j,
                        file={"path": f"C:/watch/f_{sec}_{j}.dat", "size_bytes": size, "entropy": ent},
                    )
                )

        replay_bins = trace_to_bins(pd.DataFrame(raw_events), step_s=1.0, hi_entropy_threshold=7.0)
        fb_replay = FeatureBuilder(window=10)
        fb_live = FeatureBuilder(window=10)
        fb_canon = FeatureBuilder(window=10)

        replay_outputs = []
        live_outputs = []
        canon_outputs = []
        for b_rec, ev_list, cev_list in zip(replay_bins.to_dict("records"), live_bins_events, canonical_bins_events):
            r_feat = fb_replay.push(b_rec)
            l_feat = fb_live.push(live_events_to_bin(ev_list, hi_entropy_threshold=7.0))
            c_bin, c_status = canonical_events_to_bin(cev_list, hi_entropy_threshold=7.0)
            self.assertEqual(set(c_status.keys()), set(SURVIVING_LIVE_FEATURES))
            self.assertTrue(all(v == "Proxy" for v in c_status.values()))
            c_feat = fb_canon.push(c_bin)
            if r_feat is not None:
                replay_outputs.append(extract_surviving_features(r_feat))
            if l_feat is not None:
                live_outputs.append(extract_surviving_features(l_feat))
            if c_feat is not None:
                canon_outputs.append(extract_surviving_features(c_feat))

        self.assertEqual(len(replay_outputs), 3)
        self.assertEqual(len(live_outputs), 3)
        self.assertEqual(len(canon_outputs), 3)
        for r_row, l_row, c_row in zip(replay_outputs, live_outputs, canon_outputs):
            self.assertEqual(list(r_row.keys()), SURVIVING_LIVE_FEATURES)
            for key in SURVIVING_LIVE_FEATURES:
                self.assertAlmostEqual(r_row[key], l_row[key], places=9, msg=f"Mismatch on {key}")
                self.assertAlmostEqual(r_row[key], c_row[key], places=9, msg=f"Canonical mismatch on {key}")

    def test_live_feature_status_honesty(self) -> None:
        disabled = live_feature_status("watchdog_fallback", live_model_active=False)
        self.assertTrue(all(v == "Missing" for v in disabled.values()))

        watchdog_status = live_feature_status("watchdog_fallback", live_model_active=True)
        self.assertEqual(watchdog_status["top_region_mean"], "Missing")
        self.assertEqual(watchdog_status["seq_mean"], "Missing")
        self.assertEqual(watchdog_status["n_w_sum"], "Proxy")

        etw_status = live_feature_status("windows_etw", live_model_active=True)
        self.assertEqual(etw_status["n_w_sum"], "Direct")
        self.assertEqual(etw_status["top_region_mean"], "Missing")


if __name__ == "__main__":
    unittest.main()

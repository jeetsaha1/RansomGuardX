"""Live-vs-replay parity tests on the surviving feature contract (RGX-F1, Phase 1 prep)."""
from __future__ import annotations

import unittest

import pandas as pd

from src.data.build_bins import trace_to_bins
from src.features.feature_builder import (
    SURVIVING_LIVE_FEATURES,
    FeatureBuilder,
    extract_surviving_features,
    live_events_to_bin,
)


class ParityTests(unittest.TestCase):
    def test_live_and_replay_surviving_feature_parity(self) -> None:
        """Equivalent write sequences must produce identical surviving features in both paths."""
        # 12 seconds of normalized write events (t, bytes, entropy)
        raw_events = []
        live_bins_events: list[list[dict[str, float | int]]] = [[] for _ in range(12)]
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

        replay_bins = trace_to_bins(pd.DataFrame(raw_events), step_s=1.0, hi_entropy_threshold=7.0)
        fb_replay = FeatureBuilder(window=10)
        fb_live = FeatureBuilder(window=10)

        replay_outputs = []
        live_outputs = []
        for b_rec, ev_list in zip(replay_bins.to_dict("records"), live_bins_events):
            r_feat = fb_replay.push(b_rec)
            l_feat = fb_live.push(live_events_to_bin(ev_list, hi_entropy_threshold=7.0))
            if r_feat is not None:
                replay_outputs.append(extract_surviving_features(r_feat))
            if l_feat is not None:
                live_outputs.append(extract_surviving_features(l_feat))

        self.assertEqual(len(replay_outputs), 3)
        self.assertEqual(len(live_outputs), 3)
        for r_row, l_row in zip(replay_outputs, live_outputs):
            self.assertEqual(list(r_row.keys()), SURVIVING_LIVE_FEATURES)
            for key in SURVIVING_LIVE_FEATURES:
                self.assertAlmostEqual(r_row[key], l_row[key], places=9, msg=f"Mismatch on {key}")


if __name__ == "__main__":
    unittest.main()

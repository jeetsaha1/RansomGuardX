from __future__ import annotations

import unittest

from src.common.event_schema import CanonicalEvent, SCHEMA_VERSION


class EventSchemaTests(unittest.TestCase):
    def _sample_event(self, **overrides) -> CanonicalEvent:
        base = dict(
            event_type="file_modified",
            source_adapter="watchdog_fallback",
            endpoint_id="endpoint-01",
            host_id="host-01",
            event_time=1700000000.0,
            source_confidence=0.6,
            collector_health="HEALTHY",
            sequence_id=1,
            priority_class="P1",
            attribution_class="UNKNOWN",
            attribution_confidence=0.0,
            file={
                "canonical_path": "C:/Users/demo/Documents/report.docx",
                "size_bytes": 4096,
                "extension": ".docx",
                "entropy": 7.8,
                "magic_mismatch": True,
                "honeypot_touched": False,
            },
            process=None,
            feature_availability={
                "ent_max_w": "Proxy",
                "n_w_sum": "Proxy",
                "seq_mean": "Missing",
            },
        )
        base.update(overrides)
        return CanonicalEvent(**base)

    def test_valid_canonical_event_serializes(self):
        event = self._sample_event()
        payload = event.to_dict()
        self.assertEqual(payload["schema_version"], SCHEMA_VERSION)
        self.assertEqual(payload["priority_class"], "P1")
        self.assertEqual(payload["attribution_class"], "UNKNOWN")
        self.assertEqual(payload["feature_availability"]["seq_mean"], "Missing")

    def test_rejects_invalid_enums_and_schema_version(self):
        with self.assertRaises(ValueError):
            self._sample_event(schema_version="2.0").validate()
        with self.assertRaises(ValueError):
            self._sample_event(priority_class="P9").validate()
        with self.assertRaises(ValueError):
            self._sample_event(attribution_class="MADE_UP").validate()
        with self.assertRaises(ValueError):
            self._sample_event(
                feature_availability={"ent_max_w": "Zeroed"}
            ).validate()

    def test_rejects_raw_file_contents_for_privacy(self):
        event = self._sample_event(
            file={
                "canonical_path": "C:/Users/demo/secret.txt",
                "raw_bytes": b"private user data",
            }
        )
        with self.assertRaises(ValueError):
            event.validate()


if __name__ == "__main__":
    unittest.main()
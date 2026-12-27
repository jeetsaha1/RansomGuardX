"""Overload and priority-preservation tests for PriorityEventQueue (RGX-O1, P-03)."""
from __future__ import annotations

import time
from pathlib import Path

from src.common.event_schema import CanonicalEvent
from src.runtime.event_queue import PriorityEventQueue


def _make_event(
    priority: str,
    event_type: str = "file_modified",
    event_id: str | None = None,
) -> CanonicalEvent:
    kwargs = {
        "event_type": event_type,
        "source_adapter": "watchdog_fallback",
        "endpoint_id": "ep-local",
        "host_id": "host-local",
        "event_time": time.time(),
        "priority_class": priority,
    }
    if event_id is not None:
        kwargs["event_id"] = event_id
    return CanonicalEvent(**kwargs)


def test_strict_priority_drain_order() -> None:
    queue = PriorityEventQueue(p0_capacity=4, p1_capacity=4, p2_capacity=4)
    assert queue.push(_make_event("P2", "process_activity", "e-p2")) == "enqueued"
    assert queue.push(_make_event("P1", "file_modified", "e-p1")) == "enqueued"
    assert queue.push(_make_event("P0", "honeypot_touched", "e-p0")) == "enqueued"

    assert queue.metrics()["state"] == "HEALTHY"
    drained = queue.drain()
    assert [ev.event_id for ev in drained] == ["e-p0", "e-p1", "e-p2"]


def test_p2_flood_never_displaces_p0_or_p1() -> None:
    queue = PriorityEventQueue(p0_capacity=4, p1_capacity=4, p2_capacity=3)

    for i in range(50):
        queue.push(_make_event("P2", "process_activity", f"p2-{i}"))
    assert queue.push(_make_event("P1", "file_modified", "p1-keep")) == "enqueued"
    assert queue.push(_make_event("P0", "honeypot_touched", "p0-keep")) == "enqueued"

    metrics = queue.metrics()
    assert metrics["p0_dropped"] == 0
    assert metrics["p2_aggregated"] == 47
    assert "p2_aggregated_under_load" in metrics["alerts"]

    drained_ids = [ev.event_id for ev in queue.drain()]
    assert drained_ids[0] == "p0-keep"
    assert drained_ids[1] == "p1-keep"
    assert len(drained_ids) == 5  # 1 P0 + 1 P1 + 3 P2

    summaries = queue.consume_overflow_summaries()
    assert summaries["P2"] == {"process_activity": 47}
    assert queue.consume_overflow_summaries()["P2"] == {}


def test_p1_overflow_summarized_and_marks_degraded() -> None:
    queue = PriorityEventQueue(p0_capacity=4, p1_capacity=2, p2_capacity=4)
    assert queue.push(_make_event("P1", "file_modified", "p1-0")) == "enqueued"
    assert queue.push(_make_event("P1", "file_renamed", "p1-1")) == "enqueued"
    assert queue.push(_make_event("P1", "file_modified", "p1-2")) == "summarized_p1"
    assert queue.push(_make_event("P1", "file_modified", "p1-3")) == "summarized_p1"

    metrics = queue.metrics()
    assert metrics["state"] == "DEGRADED"
    assert metrics["degraded_mode"] is True
    assert metrics["blind"] is False
    assert metrics["p1_summarized"] == 2
    assert "p1_summarized_under_load" in metrics["alerts"]

    summaries = queue.consume_overflow_summaries()
    assert summaries["P1"] == {"file_modified": 2}


def test_p0_spills_to_disk_and_recovers_in_order(tmp_path: Path) -> None:
    queue = PriorityEventQueue(
        p0_capacity=2,
        p1_capacity=2,
        p2_capacity=2,
        spill_dir=tmp_path,
        p0_spill_max_events=10,
    )
    assert queue.push(_make_event("P0", "honeypot_touched", "p0-0")) == "enqueued"
    assert queue.push(_make_event("P0", "honeypot_touched", "p0-1")) == "enqueued"
    assert queue.push(_make_event("P0", "backup_tamper", "p0-2")) == "spilled_p0"
    assert queue.push(_make_event("P0", "backup_tamper", "p0-3")) == "spilled_p0"

    metrics = queue.metrics()
    assert metrics["state"] == "DEGRADED"
    assert metrics["p0_spilled"] == 2
    assert metrics["p0_dropped"] == 0
    assert "p0_spilled_to_disk" in metrics["alerts"]

    drained = queue.drain()
    assert [ev.event_id for ev in drained] == ["p0-0", "p0-1", "p0-2", "p0-3"]
    assert queue.metrics()["p0_spilled"] == 0
    assert not (tmp_path / "p0_spill.jsonl").exists()


def test_p0_loss_triggers_blind_state_and_persists_durable_counter(
    tmp_path: Path,
) -> None:
    queue = PriorityEventQueue(
        p0_capacity=1,
        p1_capacity=2,
        p2_capacity=2,
        spill_dir=tmp_path,
        p0_spill_max_events=1,
    )
    assert queue.push(_make_event("P0", "honeypot_touched", "p0-0")) == "enqueued"
    assert queue.push(_make_event("P0", "honeypot_touched", "p0-1")) == "spilled_p0"
    assert queue.push(_make_event("P0", "backup_tamper", "p0-2")) == "dropped_p0_blind"

    metrics = queue.metrics()
    assert metrics["state"] == "BLIND"
    assert metrics["blind"] is True
    assert metrics["degraded_mode"] is True
    assert metrics["p0_dropped"] == 1
    assert "p0_dropped_blind" in metrics["alerts"]

    # Reload from the same spill_dir to verify durable loss counter survives restart.
    reloaded = PriorityEventQueue(
        p0_capacity=1,
        p1_capacity=2,
        p2_capacity=2,
        spill_dir=tmp_path,
        p0_spill_max_events=1,
    )
    reloaded_metrics = reloaded.metrics()
    assert reloaded_metrics["state"] == "BLIND"
    assert reloaded_metrics["p0_dropped"] == 1
    assert reloaded_metrics["p0_spilled"] == 1
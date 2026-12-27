"""Bounded priority event pipeline (P0 / P1 / P2) for RansomGuardX (RGX-O1, P-03)."""
from __future__ import annotations

import json
import threading
from collections import Counter, deque
from pathlib import Path
from typing import Any

from src.common.event_schema import CanonicalEvent


class PriorityEventQueue:
    """Three-tier bounded queue ensuring P2 floods never displace P0 events.

    Overflow order (Blueprint 11.2.1 / RGX-O1):
    - P2 (routine telemetry): aggregated/shed first into summary counters.
    - P1 (high-value file/process events): summarized as counters when full.
    - P0 (canary hits, tamper, containment): kept in full; spills to a bounded
      durable local JSONL buffer before any drop. If P0 cannot be stored, the
      queue enters a visible BLIND state and increments a durable loss counter.
    """

    def __init__(
        self,
        p0_capacity: int = 256,
        p1_capacity: int = 512,
        p2_capacity: int = 512,
        spill_dir: str | Path | None = None,
        p0_spill_max_bytes: int = 1_048_576,
        p0_spill_max_events: int = 2048,
    ) -> None:
        if p0_capacity < 1 or p1_capacity < 1 or p2_capacity < 1:
            raise ValueError("Queue capacities must be >= 1")
        if p0_spill_max_bytes < 0 or p0_spill_max_events < 0:
            raise ValueError("Spill limits must be >= 0")

        self.p0_capacity = int(p0_capacity)
        self.p1_capacity = int(p1_capacity)
        self.p2_capacity = int(p2_capacity)
        self.p0_spill_max_bytes = int(p0_spill_max_bytes)
        self.p0_spill_max_events = int(p0_spill_max_events)

        self._lock = threading.Lock()
        self._p0: deque[CanonicalEvent] = deque()
        self._p1: deque[CanonicalEvent] = deque()
        self._p2: deque[CanonicalEvent] = deque()

        self._spill_dir = Path(spill_dir) if spill_dir is not None else None
        self._spill_file = (
            self._spill_dir / "p0_spill.jsonl" if self._spill_dir is not None else None
        )
        self._loss_file = (
            self._spill_dir / "p0_loss_counter.json"
            if self._spill_dir is not None
            else None
        )

        self._p0_spilled: int = 0
        self._p0_dropped: int = 0
        self._p1_summarized: int = 0
        self._p2_aggregated: int = 0
        self._p1_overflow_summary: Counter[str] = Counter()
        self._p2_overflow_summary: Counter[str] = Counter()
        self._degraded_mode: bool = False
        self._blind: bool = False
        self._alerts: list[str] = []

        self._load_durable_state()

    def _load_durable_state(self) -> None:
        if self._loss_file is not None and self._loss_file.exists():
            try:
                data = json.loads(self._loss_file.read_text(encoding="utf-8"))
                self._p0_dropped = max(0, int(data.get("p0_dropped", 0)))
                if self._p0_dropped > 0:
                    self._blind = True
                    self._degraded_mode = True
                    self._add_alert("p0_loss_recorded")
            except (OSError, ValueError, TypeError):
                pass
        if self._spill_file is not None and self._spill_file.exists():
            try:
                with self._spill_file.open("r", encoding="utf-8") as fh:
                    self._p0_spilled = sum(1 for line in fh if line.strip())
                if self._p0_spilled > 0:
                    self._degraded_mode = True
                    self._add_alert("p0_spilled_to_disk")
            except OSError:
                pass

    def _save_loss_counter(self) -> None:
        if self._loss_file is None or self._spill_dir is None:
            return
        try:
            self._spill_dir.mkdir(parents=True, exist_ok=True)
            payload = json.dumps({"p0_dropped": self._p0_dropped})
            self._loss_file.write_text(payload, encoding="utf-8")
        except OSError:
            # Disk may be full; keep in-memory blind state and loss counter active.
            pass

    def _add_alert(self, code: str) -> None:
        if code not in self._alerts:
            self._alerts.append(code)

    def _spill_p0(self, event: CanonicalEvent) -> bool:
        if (
            self._spill_file is None
            or self._spill_dir is None
            or self.p0_spill_max_bytes <= 0
            or self.p0_spill_max_events <= 0
        ):
            return False
        if self._p0_spilled >= self.p0_spill_max_events:
            return False

        encoded = (json.dumps(event.to_dict(), sort_keys=True) + "\n").encode("utf-8")
        try:
            self._spill_dir.mkdir(parents=True, exist_ok=True)
            current_size = (
                self._spill_file.stat().st_size if self._spill_file.exists() else 0
            )
            if current_size + len(encoded) > self.p0_spill_max_bytes:
                return False
            with self._spill_file.open("ab") as fh:
                fh.write(encoded)
                fh.flush()
            self._p0_spilled += 1
            self._degraded_mode = True
            self._add_alert("p0_spilled_to_disk")
            return True
        except OSError:
            return False

    def push(self, event: CanonicalEvent) -> str:
        """Validate and enqueue a CanonicalEvent according to its priority_class."""
        event.validate()
        with self._lock:
            if event.priority_class == "P0":
                if len(self._p0) < self.p0_capacity:
                    self._p0.append(event)
                    return "enqueued"
                if self._spill_p0(event):
                    return "spilled_p0"
                self._p0_dropped += 1
                self._blind = True
                self._degraded_mode = True
                self._add_alert("p0_dropped_blind")
                self._save_loss_counter()
                return "dropped_p0_blind"

            if event.priority_class == "P1":
                if len(self._p1) < self.p1_capacity:
                    self._p1.append(event)
                    return "enqueued"
                self._p1_summarized += 1
                self._p1_overflow_summary[event.event_type] += 1
                self._degraded_mode = True
                self._add_alert("p1_summarized_under_load")
                return "summarized_p1"

            if len(self._p2) < self.p2_capacity:
                self._p2.append(event)
                return "enqueued"
            self._p2_aggregated += 1
            self._p2_overflow_summary[event.event_type] += 1
            self._add_alert("p2_aggregated_under_load")
            return "aggregated_p2"

    def _drain_spilled_p0(self, limit: int | None) -> list[CanonicalEvent]:
        if self._spill_file is None or not self._spill_file.exists():
            self._p0_spilled = 0
            return []
        if limit is not None and limit <= 0:
            return []
        try:
            lines = [
                line
                for line in self._spill_file.read_text(encoding="utf-8").splitlines()
                if line.strip()
            ]
        except OSError:
            return []

        take = len(lines) if limit is None else min(len(lines), limit)
        recovered: list[CanonicalEvent] = []
        for raw in lines[:take]:
            try:
                recovered.append(CanonicalEvent(**json.loads(raw)))
            except (ValueError, TypeError):
                continue

        remaining = lines[take:]
        try:
            if remaining:
                self._spill_file.write_text(
                    "\n".join(remaining) + "\n", encoding="utf-8"
                )
            else:
                self._spill_file.unlink(missing_ok=True)
        except OSError:
            pass
        self._p0_spilled = len(remaining)
        return recovered

    def drain(self, max_items: int | None = None) -> list[CanonicalEvent]:
        """Drain queued events in strict priority order: P0 (memory + spill), P1, P2."""
        with self._lock:
            result: list[CanonicalEvent] = []

            def remaining() -> int | None:
                return None if max_items is None else max(0, max_items - len(result))

            while self._p0 and (max_items is None or len(result) < max_items):
                result.append(self._p0.popleft())

            if self._p0_spilled > 0 and (max_items is None or len(result) < max_items):
                result.extend(self._drain_spilled_p0(remaining()))

            while self._p1 and (max_items is None or len(result) < max_items):
                result.append(self._p1.popleft())

            while self._p2 and (max_items is None or len(result) < max_items):
                result.append(self._p2.popleft())

            return result

    def consume_overflow_summaries(self) -> dict[str, dict[str, int]]:
        """Return and reset per-window overflow summaries for P1 and P2."""
        with self._lock:
            summaries = {
                "P1": dict(self._p1_overflow_summary),
                "P2": dict(self._p2_overflow_summary),
            }
            self._p1_overflow_summary.clear()
            self._p2_overflow_summary.clear()
            return summaries

    def metrics(self) -> dict[str, Any]:
        """Return queue depths, backpressure/loss counters, and degraded/blind state."""
        with self._lock:
            if self._blind:
                state = "BLIND"
            elif self._degraded_mode or self._p0_spilled > 0 or self._p1_summarized > 0:
                state = "DEGRADED"
            else:
                state = "HEALTHY"

            return {
                "state": state,
                "degraded_mode": self._degraded_mode,
                "blind": self._blind,
                "alerts": list(self._alerts),
                "depths": {
                    "P0": len(self._p0),
                    "P1": len(self._p1),
                    "P2": len(self._p2),
                },
                "capacities": {
                    "P0": self.p0_capacity,
                    "P1": self.p1_capacity,
                    "P2": self.p2_capacity,
                },
                "p0_spilled": self._p0_spilled,
                "p0_dropped": self._p0_dropped,
                "p1_summarized": self._p1_summarized,
                "p2_aggregated": self._p2_aggregated,
                "p1_overflow_summary": dict(self._p1_overflow_summary),
                "p2_overflow_summary": dict(self._p2_overflow_summary),
            }
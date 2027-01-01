"""Offline disk-backed store-and-forward telemetry buffer for endpoint reconnection (Phase 5)."""
from __future__ import annotations

import json
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any


_PRIORITY_EVICTION_ORDER = {"P2": 0, "P1": 1, "P0": 2}


class OfflineTelemetryBuffer:
    """Persist telemetry events while disconnected and flush cleanly on reconnect without dropping P0."""

    def __init__(self, spool_path: Path, max_events: int = 2000) -> None:
        self.spool_path = Path(spool_path)
        self.max_events = max(1, int(max_events))
        self.dropped_non_p0 = 0
        self.dropped_p0 = 0

    def _load(self) -> list[dict[str, Any]]:
        if not self.spool_path.exists():
            return []
        lines = self.spool_path.read_text(encoding="utf-8").splitlines()
        return [json.loads(line) for line in lines if line.strip()]

    def _save(self, rows: list[dict[str, Any]]) -> None:
        self.spool_path.parent.mkdir(parents=True, exist_ok=True)
        body = "\n".join(json.dumps(row, sort_keys=True) for row in rows)
        self.spool_path.write_text((body + "\n") if body else "", encoding="utf-8")

    def enqueue(self, event: Mapping[str, Any]) -> bool:
        """Append event to local spool; evict lowest-priority (P2/P1) items first if full."""
        rows = self._load()
        entry = dict(event)
        incoming_prio = str(entry.get("priority_class", "P1"))
        if len(rows) >= self.max_events:
            # Never drop P0 when any P1/P2 event can be evicted first.
            evict_idx = None
            best_rank = _PRIORITY_EVICTION_ORDER.get(incoming_prio, 1)
            for idx, existing in enumerate(rows):
                rank = _PRIORITY_EVICTION_ORDER.get(str(existing.get("priority_class", "P1")), 1)
                if rank < best_rank:
                    evict_idx = idx
                    break
            if evict_idx is None:
                if incoming_prio == "P0":
                    self.dropped_p0 += 1
                else:
                    self.dropped_non_p0 += 1
                return False
            evicted = rows.pop(evict_idx)
            if str(evicted.get("priority_class", "P1")) == "P0":
                self.dropped_p0 += 1
            else:
                self.dropped_non_p0 += 1

        rows.append(entry)
        self._save(rows)
        return True

    def pending(self) -> list[dict[str, Any]]:
        return self._load()

    def pending_count(self) -> int:
        return len(self._load())

    def flush(
        self,
        sender: Callable[[list[dict[str, Any]]], Mapping[str, Any]],
        batch_size: int = 200,
    ) -> dict[str, int]:
        """Deliver buffered events chronologically on reconnect and clear acknowledged entries."""
        rows = self._load()
        if not rows:
            return {"flushed": 0, "accepted": 0, "deduplicated": 0, "remaining": 0}

        batch_size = max(1, int(batch_size))
        total_accepted = 0
        total_dedup = 0
        flushed = 0

        idx = 0
        while idx < len(rows):
            chunk = rows[idx: idx + batch_size]
            res = sender(chunk)
            total_accepted += int(res.get("accepted", len(chunk)))
            total_dedup += int(res.get("deduplicated", 0))
            flushed += len(chunk)
            idx += len(chunk)
            self._save(rows[idx:])

        return {
            "flushed": flushed,
            "accepted": total_accepted,
            "deduplicated": total_dedup,
            "remaining": len(self._load()),
        }

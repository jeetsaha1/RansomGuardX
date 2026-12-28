"""Canonical Event Schema v1 for RansomGuardX endpoint telemetry."""
from __future__ import annotations

import time
import uuid
from dataclasses import asdict, dataclass, field
from typing import Any

SCHEMA_VERSION = "1.0"

ALLOWED_EVENT_TYPES = {
    "file_created",
    "file_modified",
    "file_deleted",
    "file_renamed",
    "honeypot_touched",
    "process_activity",
    "backup_tamper",
    "collector_health",
}
ALLOWED_COLLECTOR_HEALTH = {"HEALTHY", "DEGRADED", "BLIND", "STOPPED"}
ALLOWED_PRIORITY_CLASSES = {"P0", "P1", "P2"}
ALLOWED_ATTRIBUTION_CLASSES = {
    "DIRECT_OS",
    "TEMPORAL",
    "REMOTE_SHARE",
    "INJECTION_SUSPECTED",
    "UNKNOWN",
}
ALLOWED_FEATURE_AVAILABILITY = {"Direct", "Proxy", "Missing"}
FORBIDDEN_FILE_KEYS = {"content", "raw_bytes", "file_bytes"}


@dataclass
class CanonicalEvent:
    """Versioned normalized telemetry event (Appendix B + v2.1 additions)."""

    event_type: str
    source_adapter: str
    endpoint_id: str
    host_id: str
    event_time: float
    ingestion_time: float = field(default_factory=time.time)
    event_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    schema_version: str = SCHEMA_VERSION
    user_id: str | None = None
    session_id: str | None = None
    source_confidence: float = 0.0
    collector_health: str = "HEALTHY"
    sequence_id: int | None = None
    correlation_id: str | None = None
    priority_class: str = "P1"
    attribution_class: str = "UNKNOWN"
    attribution_confidence: float = 0.0
    coverage_scope: str = "configured_watch_paths"
    file: dict[str, Any] | None = None
    process: dict[str, Any] | None = None
    feature_availability: dict[str, str] = field(default_factory=dict)
    provenance: dict[str, Any] = field(default_factory=dict)

    def validate(self) -> None:
        if self.schema_version != SCHEMA_VERSION:
            raise ValueError(f"Unsupported schema_version: {self.schema_version!r}")
        for name in ("event_id", "endpoint_id", "host_id", "source_adapter"):
            value = getattr(self, name)
            if not isinstance(value, str) or not value.strip():
                raise ValueError(f"{name} must be a non-empty string")
        if self.event_type not in ALLOWED_EVENT_TYPES:
            raise ValueError(f"Invalid event_type: {self.event_type!r}")
        if self.event_time <= 0 or self.ingestion_time <= 0:
            raise ValueError("event_time and ingestion_time must be positive timestamps")
        if not (0.0 <= self.source_confidence <= 1.0):
            raise ValueError("source_confidence must be between 0.0 and 1.0")
        if not (0.0 <= self.attribution_confidence <= 1.0):
            raise ValueError("attribution_confidence must be between 0.0 and 1.0")
        if self.collector_health not in ALLOWED_COLLECTOR_HEALTH:
            raise ValueError(f"Invalid collector_health: {self.collector_health!r}")
        if self.priority_class not in ALLOWED_PRIORITY_CLASSES:
            raise ValueError(f"Invalid priority_class: {self.priority_class!r}")
        if self.attribution_class not in ALLOWED_ATTRIBUTION_CLASSES:
            raise ValueError(f"Invalid attribution_class: {self.attribution_class!r}")
        for feat_name, status in self.feature_availability.items():
            if status not in ALLOWED_FEATURE_AVAILABILITY:
                raise ValueError(
                    f"Invalid availability {status!r} for feature {feat_name!r}"
                )
        if self.file is not None:
            forbidden = FORBIDDEN_FILE_KEYS.intersection(self.file.keys())
            if forbidden:
                raise ValueError(
                    f"Raw file content keys are forbidden in telemetry: {sorted(forbidden)}"
                )

    def to_dict(self) -> dict[str, Any]:
        self.validate()
        return asdict(self)
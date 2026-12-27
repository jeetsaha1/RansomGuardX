"""Hardened honeypot (canary) deployment and integrity monitoring (P-05, RGX-E2)."""
from __future__ import annotations

import hashlib
import os
import secrets
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class HoneypotRecord:
    """Tracked metadata for a single synthetic canary file."""

    path: str
    norm_key: str
    folder: str
    extension: str
    sha256: str
    size_bytes: int
    created_ts: float

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class HoneypotManager:
    """Manages randomized, synthetic-only decoys with SHA-256 integrity checks.

    Closes P-05:
    - Randomized filenames instead of fixed predictable names.
    - Purely synthetic payloads (never reads or copies user files).
    - Continuous integrity verification detecting modification, deletion, or
      unreadable tampering.
    """

    _STEMS = (
        "quarterly_ledger",
        "project_notes",
        "vendor_schedule",
        "audit_summary",
        "expense_draft",
        "meeting_minutes",
        "inventory_sheet",
        "client_roster",
    )
    _EXTENSIONS = (".txt", ".csv", ".pdf", ".rtf")

    def __init__(self) -> None:
        self._records: dict[str, HoneypotRecord] = {}
        self._tamper_count: int = 0
        self._last_check_ts: float | None = None

    @staticmethod
    def _key(path: str | Path) -> str:
        return os.path.normcase(os.path.abspath(os.fspath(path)))

    @classmethod
    def _synthetic_payload(cls, extension: str, token: str) -> bytes:
        """Generate purely synthetic benign bytes matching the decoy extension."""
        body = (
            f"RansomGuardX synthetic canary record ({token}).\n"
            "Do not edit or rely on this generated placeholder file.\n"
        )
        if extension == ".csv":
            rows = [
                "item_id,category,quarter,units,status",
                *[
                    f"{token}-{i:03d},synthetic,Q{(i % 4) + 1},{10 + i},archived"
                    for i in range(1, 65)
                ],
            ]
            return ("\n".join(rows) + "\n").encode("utf-8")
        if extension == ".pdf":
            # Minimal valid PDF header so magic-byte inspection matches .pdf.
            return (
                b"%PDF-1.4\n"
                + f"% Synthetic canary {token}\n".encode("ascii")
                + (body * 32).encode("utf-8")
                + b"%%EOF\n"
            )
        if extension == ".rtf":
            escaped = body.replace("\n", "\\par ")
            return (
                "{\\rtf1\\ansi\\deff0 " + (escaped * 32) + "}"
            ).encode("utf-8")
        return (body * 48).encode("utf-8")

    def _random_filename(self, used_names: set[str]) -> tuple[str, str]:
        for _ in range(32):
            stem = secrets.choice(self._STEMS)
            ext = secrets.choice(self._EXTENSIONS)
            token = secrets.token_hex(4)
            name = f"{stem}_{token}{ext}"
            if name not in used_names:
                used_names.add(name)
                return name, ext
        token = secrets.token_hex(8)
        return f"canary_{token}.txt", ".txt"

    def deploy(self, folder: Path, count: int) -> list[HoneypotRecord]:
        """Deploy `count` randomized synthetic decoys into `folder`."""
        target_count = max(0, int(count))
        if target_count == 0:
            return []

        folder.mkdir(parents=True, exist_ok=True)
        existing_in_folder = [
            rec
            for rec in self._records.values()
            if rec.folder == self._key(folder)
        ]
        needed = max(0, target_count - len(existing_in_folder))
        if needed == 0:
            return existing_in_folder

        used_names = {Path(rec.path).name for rec in existing_in_folder}
        created: list[HoneypotRecord] = []

        for _ in range(needed):
            name, ext = self._random_filename(used_names)
            token = secrets.token_hex(6)
            payload = self._synthetic_payload(ext, token)
            path = folder / name
            try:
                path.write_bytes(payload)
            except OSError:
                continue
            digest = hashlib.sha256(payload).hexdigest()
            norm_key = self._key(path)
            rec = HoneypotRecord(
                path=str(path),
                norm_key=norm_key,
                folder=self._key(folder),
                extension=ext,
                sha256=digest,
                size_bytes=len(payload),
                created_ts=time.time(),
            )
            self._records[norm_key] = rec
            created.append(rec)

        return existing_in_folder + created

    def is_honeypot(self, path: str | Path | None) -> bool:
        if not path:
            return False
        return self._key(path) in self._records

    def keys(self) -> set[str]:
        return set(self._records.keys())

    def records(self) -> list[HoneypotRecord]:
        return list(self._records.values())

    def verify_integrity(self) -> list[dict[str, Any]]:
        """Check every deployed decoy for deletion, read failure, or hash mismatch."""
        self._last_check_ts = time.time()
        findings: list[dict[str, Any]] = []

        for rec in list(self._records.values()):
            path = Path(rec.path)
            if not path.exists():
                findings.append(
                    {
                        "path": rec.path,
                        "status": "deleted",
                        "expected_sha256": rec.sha256,
                        "actual_sha256": None,
                        "detected_ts": self._last_check_ts,
                    }
                )
                continue

            try:
                # Bounded read: synthetic decoys are small, cap at 256 KiB.
                with path.open("rb") as fh:
                    data = fh.read(262_144)
                actual_size = path.stat().st_size
            except OSError as exc:
                findings.append(
                    {
                        "path": rec.path,
                        "status": "unreadable",
                        "expected_sha256": rec.sha256,
                        "actual_sha256": None,
                        "error": str(exc),
                        "detected_ts": self._last_check_ts,
                    }
                )
                continue

            actual_hash = hashlib.sha256(data).hexdigest()
            if actual_size != rec.size_bytes or actual_hash != rec.sha256:
                findings.append(
                    {
                        "path": rec.path,
                        "status": "modified",
                        "expected_sha256": rec.sha256,
                        "actual_sha256": actual_hash,
                        "expected_size": rec.size_bytes,
                        "actual_size": actual_size,
                        "detected_ts": self._last_check_ts,
                    }
                )

        if findings:
            self._tamper_count += len(findings)
        return findings

    def status(self) -> dict[str, Any]:
        return {
            "deployed_count": len(self._records),
            "tamper_events_detected": self._tamper_count,
            "last_integrity_check_ts": self._last_check_ts,
            "decoys": [rec.to_dict() for rec in self._records.values()],
        }
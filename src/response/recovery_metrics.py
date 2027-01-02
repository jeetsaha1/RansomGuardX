import json
import hashlib
from pathlib import Path
from datetime import datetime, timezone
from typing import Dict, Any, List, Optional

class RecoveryMetricsLogger:
    """
    Member 3 - Phase 5/6 Restore Drill Evidence & Recovery Metrics Logger (Section 5.3, Phase 5-6).
    Tracks Recovery Point Objective (RPO), Recovery Time Objective (RTO),
    hash-verification success rates, and durable restore-drill logs.
    """
    def __init__(self, log_dir: Optional[Path] = None):
        base_dir = Path(__file__).resolve().parent.parent.parent
        self.log_dir = log_dir or (base_dir / "data" / "recovery_logs")
        self.log_dir.mkdir(parents=True, exist_ok=True)

    def record_restore_drill(
        self,
        drill_id: str,
        total_files: int,
        restored_files: int,
        hash_verified_count: int,
        rpo_seconds: float,
        rto_seconds: float,
        failures: Optional[List[Dict[str, Any]]] = None
    ) -> Dict[str, Any]:
        """
        Logs a structured restore-drill evidence record.
        """
        success_rate = (hash_verified_count / total_files * 100.0) if total_files > 0 else 100.0
        
        record = {
            "drill_id": drill_id,
            "timestamp_utc": datetime.now(timezone.utc).isoformat(),
            "total_files": total_files,
            "restored_files": restored_files,
            "hash_verified_count": hash_verified_count,
            "hash_verification_rate_pct": round(success_rate, 2),
            "rpo_seconds": rpo_seconds,
            "rto_seconds": rto_seconds,
            "failures": failures or [],
            "status": "PASSED" if success_rate == 100.0 and len(failures or []) == 0 else "DEGRADED"
        }

        log_file = self.log_dir / f"{drill_id}.json"
        with open(log_file, "w", encoding="utf-8") as f:
            json.dump(record, f, indent=2)

        return record

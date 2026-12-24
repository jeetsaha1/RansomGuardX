import subprocess
import shutil
from typing import Dict, Any, List
from datetime import datetime

class BackupTargetingDetector:
    """
    Member 3 - Phase 1 Deliverable (RGX-R3).
    Monitors process execution events and system signals for backup-targeting indicators:
    1. Shadow Copy (VSS) deletion / resizing attempts.
    2. System recovery feature tampering (bcdedit, wmic shadowcopy).
    3. Backup service stoppage commands.
    """
    
    SUSPICIOUS_COMMAND_PATTERNS = [
        "vssadmin delete shadows",
        "vssadmin resize shadowstorage",
        "wmic shadowcopy delete",
        "bcdedit /set {default} recoveryenabled no",
        "bcdedit /set {default} bootstatuspolicy ignoreallfailures",
        "wbadmin delete catalog",
        "net stop vss",
        "net stop backup"
    ]

    def evaluate_command_line(self, process_name: str, cmdline: str) -> Dict[str, Any]:
        """
        Evaluates process command lines for backup destruction attempts.
        Returns an independent evidence signal for the Policy Engine.
        """
        cmdline_lower = cmdline.lower()
        matched_indicators = []

        for pattern in self.SUSPICIOUS_COMMAND_PATTERNS:
            if pattern in cmdline_lower:
                matched_indicators.append(pattern)

        if matched_indicators:
            return {
                "evidence_family": "backup_tamper",
                "is_threat": True,
                "severity": "Critical",
                "matched_patterns": matched_indicators,
                "process_name": process_name,
                "timestamp_utc": datetime.utcnow().isoformat(),
                "description": "Detected attempt to delete or disable system backups/shadow copies."
            }

        return {
            "evidence_family": "backup_tamper",
            "is_threat": False,
            "severity": "Normal",
            "matched_patterns": [],
            "process_name": process_name,
            "timestamp_utc": datetime.utcnow().isoformat(),
            "description": "No backup tampering detected."
        }
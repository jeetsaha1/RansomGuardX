import re
from datetime import datetime, timezone
from typing import Dict, Any

class BackupTargetingDetector:
    """
    Member 3 - Phase 1 Deliverable (RGX-R3).
    Monitors command-line execution events for backup-targeting indicators.
    """
    
    SUSPICIOUS_REGEX_PATTERNS = [
        r"vssadmin(\.exe)?\s+delete\s+shadows",
        r"vssadmin(\.exe)?\s+resize\s+shadowstorage",
        r"wmic(\.exe)?\s+shadowcopy\s+delete",
        r"bcdedit(\.exe)?\s+.*recoveryenabled\s+no",
        r"bcdedit(\.exe)?\s+.*bootstatuspolicy\s+ignoreallfailures",
        r"wbadmin(\.exe)?\s+delete\s+catalog",
        r"(net|sc|powershell|pwsh)(\.exe)?\s+.*(stop|stop-service).*\bvss\b",
        r"(net|sc|powershell|pwsh)(\.exe)?\s+.*(stop|stop-service).*\bbackup\b",
        r"stop-service.*-name\s+[\'\"]?vss[\'\"]?"
    ]

    def __init__(self):
        self.compiled_patterns = [re.compile(p, re.IGNORECASE) for p in self.SUSPICIOUS_REGEX_PATTERNS]

    def evaluate_command_line(self, process_name: str, cmdline: str) -> Dict[str, Any]:
        matched_indicators = []
        for pattern in self.compiled_patterns:
            if pattern.search(cmdline):
                matched_indicators.append(pattern.pattern)

        if matched_indicators:
            return {
                "evidence_family": "backup_tamper",
                "is_threat": True,
                "severity": "Critical",
                "matched_patterns": matched_indicators,
                "process_name": process_name,
                "timestamp_utc": datetime.now(timezone.utc).isoformat(),
                "description": "Detected attempt to delete or disable system backups/shadow copies."
            }

        return {
            "evidence_family": "backup_tamper",
            "is_threat": False,
            "severity": "Normal",
            "matched_patterns": [],
            "process_name": process_name,
            "timestamp_utc": datetime.now(timezone.utc).isoformat(),
            "description": "No backup tampering detected."
        }
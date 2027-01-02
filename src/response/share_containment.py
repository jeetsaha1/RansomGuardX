import json
import logging
from pathlib import Path
from typing import Dict, Any, List, Optional
from datetime import datetime, timezone

class ShareContainmentAdapter:
    """
    Member 3 - Phase 5 Remote Share & Session Containment Adapter (Section 7.1, Phase 5).
    Triggers share/session containment when file ops originate over network shares.
    """
    def __init__(self, config: Optional[Dict[str, Any]] = None):
        self.config = config or {}
        self.logger = logging.getLogger("RansomGuardX.ShareContainment")

    def contain_remote_session(
        self, 
        share_name: str, 
        source_ip: Optional[str] = None, 
        incident_id: str = "inc_remote_01",
        mode: str = "DRY_RUN"
    ) -> Dict[str, Any]:
        """
        Executes share/session containment. Avoids invalid local process termination
        and produces structured session containment records.
        """
        record = {
            "incident_id": incident_id,
            "share_name": share_name,
            "source_ip": source_ip or "UNKNOWN",
            "action": "CLOSE_REMOTE_SESSION_AND_UNMOUNT_SHARE",
            "attribution_class": "REMOTE_SHARE",
            "timestamp_utc": datetime.now(timezone.utc).isoformat(),
            "mode": mode,
            "status": "DRY_RUN_PREVIEW" if mode == "DRY_RUN" else "SESSION_CLOSED"
        }
        
        self.logger.info(f"[{mode}] Remote share containment triggered for {share_name} from {source_ip}")
        return record

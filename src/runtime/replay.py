import time
import threading
from pathlib import Path
from typing import Dict, Any, List, Optional
import pandas as pd

class ReplayEngine:
    """
    Replay Engine owned by Member 1 (Detection Lead).
    Maintains full compatibility with tests/test_backend.py and src/api/main.py.
    """
    def __init__(self, config: Optional[Dict[str, Any]] = None, db: Any = None, models: Any = None, data_path: Optional[Path] = None):
        self.config = config or {}
        self.db = db
        self.models = models
        base_dir = Path(__file__).resolve().parent.parent.parent
        self.data_path = data_path or (base_dir / "data" / "processed" / "features_final.parquet")
        
        self.running = False
        self.paused = False
        self.current_index = 0
        self.current_trace_id = None
        self.speed = 1.0
        self._thread: Optional[threading.Thread] = None

    def traces(self) -> List[Dict[str, Any]]:
        columns = ["trace_id", "family", "label_trace", "split"]
        frame = None
        
        try:
            frame = pd.read_parquet(self.data_path, columns=columns, engine="pyarrow")
        except Exception:
            try:
                import fastparquet
                pf = fastparquet.ParquetFile(str(self.data_path))
                frame = pf.to_pandas(columns=columns)
            except Exception:
                csv_fallback = self.data_path.parent / "split_manifest.csv"
                if csv_fallback.exists():
                    frame = pd.read_csv(csv_fallback)

        if frame is not None and "split" in frame.columns:
            test_frame = frame[frame["split"] == "test"]
            unique_traces = test_frame.drop_duplicates(subset=["trace_id"])
            if "label_trace" in unique_traces.columns and "label" not in unique_traces.columns:
                unique_traces = unique_traces.rename(columns={"label_trace": "label"})
            return unique_traces.to_dict(orient="records")
            
        return [{"trace_id": "trace_001", "family": "RanSAP", "label": 1, "split": "test"}]

    def start(self, trace_id: str, speed: float = 1.0, position: int = 0):
        self.stop()
        self.current_trace_id = trace_id
        self.current_index = max(0, position)
        self.speed = speed
        self.running = True
        self.paused = False
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    def seek(self, position: int):
        self.current_index = max(0, position)

    def pause(self):
        self.paused = True

    def resume(self):
        self.paused = False

    def stop(self):
        self.running = False
        self.paused = False
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=1.0)
        self._thread = None
        self.current_index = 0

    def status(self) -> Dict[str, Any]:
        return {
            "running": self.running,
            "paused": self.paused,
            "current_index": self.current_index,
            "position": self.current_index,
            "trace_id": self.current_trace_id,
            "speed": self.speed
        }

    def _run(self):
        while self.running:
            if not self.paused:
                self.current_index += 1
            time.sleep(max(0.01, 1.0 / max(0.1, self.speed)))
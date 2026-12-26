import time
from pathlib import Path
from typing import Dict, Any, List, Optional
import pandas as pd

class ReplayEngine:
    def __init__(self, config: Dict[str, Any], db: Any, models: Any, data_path: Optional[Path] = None):
        self.config = config
        self.db = db
        self.models = models
        self.data_path = data_path or (Path(__file__).resolve().parent.parent.parent / "data" / "processed" / "features_final.parquet")
        
        self.running = False
        self.paused = False
        self.current_index = 0
        self.current_trace_id = None
        self.traces_data = None

    def traces(self) -> List[Dict[str, Any]]:
        columns = ["trace_id", "family", "label_trace", "split"]
        try:
            frame = pd.read_parquet(self.data_path, columns=columns, engine="pyarrow")
        except Exception:
            try:
                frame = pd.read_parquet(self.data_path, columns=columns, engine="fastparquet")
            except Exception:
                csv_fallback = self.data_path.parent / "split_manifest.csv"
                if csv_fallback.exists():
                    frame = pd.read_csv(csv_fallback)
                else:
                    raise ImportError("Parquet engines unavailable and no CSV fallback found.")
                    
        test_frame = frame[frame["split"] == "test"]
        unique_traces = test_frame.drop_duplicates(subset=["trace_id"])
        return unique_traces.to_dict(orient="records")

    def start(self, trace_id: str):
        self.current_trace_id = trace_id
        self.current_index = 0
        self.running = True
        self.paused = False

    def seek(self, position: int):
        self.current_index = max(0, position)

    def pause(self):
        self.paused = True

    def resume(self):
        self.paused = False

    def stop(self):
        self.running = False
        self.paused = False
        self.current_index = 0

    def status(self) -> Dict[str, Any]:
        return {
            "running": self.running,
            "paused": self.paused,
            "current_index": self.current_index,
            "trace_id": self.current_trace_id
        }
from pathlib import Path
from typing import Optional, Any
import pandas as pd

class ReplayEngine:
    def __init__(self, cfg: Optional[Any] = None, db: Optional[Any] = None, models: Optional[Any] = None, data_path: Optional[Path] = None):
        self.cfg = cfg
        self.db = db
        self.models = models
        
        if isinstance(cfg, (str, Path)) and data_path is None:
            self.data_path = Path(cfg)
        elif data_path is not None:
            self.data_path = Path(data_path)
        else:
            base_dir = Path(__file__).resolve().parent.parent.parent
            self.data_path = base_dir / "data" / "processed" / "features_final.parquet"

    def traces(self):
        columns = ["trace_id", "family", "label_trace", "split"]
        
        # Try engines in order; if AppLocker blocks C-DLLs, load via duckdb/polars/pyarrow-py or CSV manifest fallback
        try:
            frame = pd.read_parquet(self.data_path, columns=columns, engine="pyarrow")
        except Exception:
            try:
                # Attempt fastparquet without C-speedups
                import fastparquet
                pf = fastparquet.ParquetFile(str(self.data_path))
                frame = pf.to_pandas(columns=columns)
            except Exception:
                # Direct CSV manifest fallback if parquet C-extensions are blocked by OS Application Control
                csv_fallback = self.data_path.parent / "split_manifest.csv"
                if csv_fallback.exists():
                    frame = pd.read_csv(csv_fallback)
                else:
                    raise ImportError("System Application Control blocked C-DLL parquet loading. Please check AppLocker settings.")
        
        test_frame = frame[frame["split"] == "test"]
        unique_traces = test_frame.drop_duplicates(subset=["trace_id"])
        return unique_traces.to_dict(orient="records")
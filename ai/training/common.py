"""Paths and small helpers shared by the training scripts."""
import json
import os
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
# Override with VIBE_DATA / VIBE_RUNS to put the large files on another drive
DATA = Path(os.getenv("VIBE_DATA") or HERE / "data")
RUNS = Path(os.getenv("VIBE_RUNS") or HERE / "runs")


def log(message: str) -> None:
    line = f"[{time.strftime('%Y-%m-%d %H:%M:%S')}] {message}"
    print(line, flush=True)
    RUNS.mkdir(parents=True, exist_ok=True)
    with open(RUNS / "log.txt", "a", encoding="utf-8") as fh:
        fh.write(line + "\n")


def write_json(path: Path, value) -> None:
    """Write via a temporary file so a power cut cannot leave half a file."""
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(value, indent=2), encoding="utf-8")
    os.replace(tmp, path)


def keep_awake() -> None:
    """Stop Windows from sleeping while this process runs (screen may turn off)."""
    if os.name == "nt":
        import ctypes

        ES_CONTINUOUS, ES_SYSTEM_REQUIRED = 0x80000000, 0x00000001
        ctypes.windll.kernel32.SetThreadExecutionState(ES_CONTINUOUS | ES_SYSTEM_REQUIRED)

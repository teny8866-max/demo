"""Keep runtime scratch files next to this portable application."""
import os
import sys
from pathlib import Path
runtime_data = Path(os.environ.get('ROXY_DATA_DIR') or (Path(sys.executable).resolve().parent / 'data'))
runtime_data.mkdir(parents=True, exist_ok=True)
os.environ['TEMP'] = str(runtime_data)
os.environ['TMP'] = str(runtime_data)

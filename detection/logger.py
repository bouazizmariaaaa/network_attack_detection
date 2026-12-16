cat > detection/logger.py <<'EOF'
from datetime import datetime
import os

LOG_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "detection.log")
def log_alert(message: str) -> None:
    line = f"[{datetime.now():%Y-%m-%d %H:%M:%S}] {message}"
    print(line, flush=True)
    with open(LOG_FILE, "a", encoding="utf-8") as f:
        f.write(line + "\n")
EOF

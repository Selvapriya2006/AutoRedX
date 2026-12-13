from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
DATABASE_PATH = BASE_DIR / "database" / "security_scans.db"
REPORTS_DIR = BASE_DIR / "reports"
COMMON_PORTS = (21, 22, 23, 25, 80, 443, 445, 3389, 8080)

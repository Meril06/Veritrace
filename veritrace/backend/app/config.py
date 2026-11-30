"""Runtime configuration. Everything is local; no network settings."""
import os
import re
from contextvars import ContextVar
from pathlib import Path

BACKEND_DIR = Path(__file__).resolve().parent.parent


def _load_dotenv() -> None:
    """Read KEY=value lines from a .env next to backend/ or in the project root. Real environment variables win, blank values
    are ignored, and nothing is loaded under pytest, so a key in .env can never change a test run."""
    import sys
    if "pytest" in sys.modules:
        return
    for path in (BACKEND_DIR / ".env", BACKEND_DIR.parent / ".env"):
        try:
            lines = path.read_text(encoding="utf-8").splitlines()
        except OSError:
            continue
        for line in lines:
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, _, val = line.partition("=")
            key, val = key.strip(), val.strip().strip('"').strip("'")
            if key.startswith("VERITRACE_") and val and key not in os.environ:
                os.environ[key] = val


_load_dotenv()


ORG_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{1,39}$")
DEFAULT_ORG = "default"
_ORG: ContextVar[str | None] = ContextVar("veritrace_org", default=None)


def valid_org(org: str) -> bool:
    return bool(ORG_RE.fullmatch(org or ""))


def set_org(org: str | None):
    """Bind the current request to an organisation. Returns a token for reset_org."""
    if org is not None and not valid_org(org):
        raise ValueError("Invalid organisation id.")
    return _ORG.set(org)


def reset_org(token) -> None:
    _ORG.reset(token)


def base_dir() -> Path:
    """Root data directory. Read at call time so tests can override it."""
    raw = os.environ.get("VERITRACE_DATA", "").strip()
    path = Path(raw) if raw else BACKEND_DIR / "data"
    path.mkdir(parents=True, exist_ok=True)
    return path


def data_dir() -> Path:
    """Where the current organisation's database and evidence live. Each organisation has its own directory,
    so one organisation's request can never open another's database. The default organisation uses the root."""
    org = _ORG.get()
    if not org or org == DEFAULT_ORG:
        return base_dir()
    path = base_dir() / "orgs" / org
    path.mkdir(parents=True, exist_ok=True)
    return path


def db_path() -> Path:
    return data_dir() / "veritrace.db"


def evidence_dir() -> Path:
    path = data_dir() / "evidence"
    path.mkdir(parents=True, exist_ok=True)
    return path


def quarantine_dir() -> Path:
    path = data_dir() / "quarantine"
    path.mkdir(parents=True, exist_ok=True)
    return path


MAX_UPLOAD_BYTES = 5 * 1024 * 1024
# Script and markup files a customer may submit for file triage. They are stored read-only and read as text; they are
# never executed, opened or rendered. Compiled binaries and documents stay unsupported (they are quarantined).
SCRIPT_EXTENSIONS = {".ps1", ".js", ".vbs", ".bat", ".cmd", ".hta", ".sh", ".py"}
ALLOWED_EXTENSIONS = {".eml", ".txt", ".csv", ".json"} | SCRIPT_EXTENSIONS

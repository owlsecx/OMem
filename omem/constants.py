from __future__ import annotations

import os
import re
from pathlib import Path

# ═══════════════════════════════════════════════════════════════════════════
#  CONSTANTS
# ═══════════════════════════════════════════════════════════════════════════

TOOL        = "OMem"
VERSION     = "2.0.0"
DEV         = "khaled.s.haddad"
SITE        = "owlsec.org"
YEAR        = "2026"

BASE_DIR    = Path.home() / ".omem"
DUMP_DIR    = BASE_DIR / "dumps"
REPORT_DIR  = BASE_DIR / "reports"
LOG_FILE    = BASE_DIR / "omem_forensic.log"
CONFIG_FILE = BASE_DIR / "omem.ini"
YARA_DIR    = BASE_DIR / "yara_rules"

os.umask(0o077)                                 # dumps hold passwords: only for the owner


def make_dirs() -> str:
    """Create the working directories; returns the reason when that fails."""
    try:
        for d in (BASE_DIR, DUMP_DIR, REPORT_DIR, YARA_DIR):
            d.mkdir(parents=True, exist_ok=True)
        BASE_DIR.chmod(0o700)
    except OSError as e:
        return f"{BASE_DIR}: {e.strerror or e}"
    return ""


HOME_PROBLEM = make_dirs()

_SAFE_NAME_RE = re.compile(r"[^A-Za-z0-9._+-]+")


def _safe_proc_name(name: str) -> str:
    """Sanitize process name for use in dump filenames (path safety)."""
    cleaned = _SAFE_NAME_RE.sub("_", (name or "unknown")[:48]).strip("._")
    return cleaned or "unknown"


def _safe_under(base: Path, user_path: str) -> Path | None:
    """Resolve user_path and ensure it stays under base (no traversal)."""
    if not user_path or "\x00" in user_path:
        return None
    try:
        target = Path(os.path.expanduser(user_path)).resolve()
        base_r = base.resolve()
        target.relative_to(base_r)
        return target
    except (ValueError, OSError, RuntimeError):
        return None

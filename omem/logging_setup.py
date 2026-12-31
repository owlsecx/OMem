from __future__ import annotations

import logging

from .constants import HOME_PROBLEM, LOG_FILE

# ═══════════════════════════════════════════════════════════════
#  LOGGING — chain of custody
# ═══════════════════════════════════════════════════════════════

logger = logging.getLogger("omem")
logger.setLevel(logging.DEBUG)
logger.propagate = False
try:
    _fh: logging.Handler = logging.NullHandler() if HOME_PROBLEM else logging.FileHandler(
        LOG_FILE, encoding="utf-8", errors="backslashreplace")
except OSError:
    _fh = logging.NullHandler()
_fh.setFormatter(logging.Formatter(
    "%(asctime)s | %(levelname)-8s | %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S"))
logger.addHandler(_fh)

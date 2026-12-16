from __future__ import annotations

import logging

from .constants import LOG_FILE

# ═══════════════════════════════════════════════════════════════════════════
#  LOGGING — chain of custody
# ═══════════════════════════════════════════════════════════════════════════

_fh = logging.FileHandler(LOG_FILE, encoding="utf-8")
_fh.setFormatter(logging.Formatter(
    "%(asctime)s | %(levelname)-8s | %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S"))
logger = logging.getLogger("omem")
logger.setLevel(logging.DEBUG)
logger.addHandler(_fh)

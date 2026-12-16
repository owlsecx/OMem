from __future__ import annotations

import argparse
import os
import re
import sys
from pathlib import Path

from .colours import C, c, clear
from .config import _cfgi
from .constants import DEV, SITE, VERSION
from .logging_setup import logger
from .module_entropy import _entropy
from .module_ioc import BUILTIN_IOCS, _load_custom_rules
from .progress_bar import _human_bytes
from .status_display import _err, _info, _ok

# ═══════════════════════════════════════════════════════════════════════════
#  ENTRY POINT
# ═══════════════════════════════════════════════════════════════════════════

def _handle_sigint(_sig, _frame):
    clear()
    print(c(f"\n  [!] OMem interrupted.  {DEV}  ·  {SITE}\n", C.YELLOW))
    logger.info("SESSION_INTERRUPTED")
    sys.exit(0)


def build_cli() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        prog="OMem",
        description=f"OMem {VERSION} — Volatile Memory Forensic Analyser",
    )
    ap.add_argument("--version", action="version", version=f"OMem {VERSION}")
    ap.add_argument("--offline", metavar="DUMP",
                    help="Analyse a saved .raw dump (no live PID; may run without root)")
    ap.add_argument("--mode", choices=["strings", "entropy", "ioc"], default="strings",
                    help="Offline analysis mode (default: strings)")
    ap.add_argument("--list-dumps", action="store_true",
                    help="List dumps under ~/.omem/dumps")
    return ap


def _cli_offline(dump: str, mode: str) -> int:
    dump_path = Path(os.path.expanduser(dump)).resolve()
    if not dump_path.is_file():
        _err(f"Dump not found: {dump_path}")
        return 2
    # Non-interactive reuse of offline module path logic
    size = dump_path.stat().st_size
    _info(f"Offline {mode} on {dump_path} ({_human_bytes(size)})")
    chunk_sz = _cfgi("general", "chunk_size", 1048576)
    if mode == "strings":
        min_len = _cfgi("general", "min_string_len", 6)
        ascii_re = re.compile(rb"[\x20-\x7e]{" + str(min_len).encode() + rb",}")
        count = 0
        with open(dump_path, "rb") as fh:
            while True:
                data = fh.read(chunk_sz)
                if not data:
                    break
                for m in ascii_re.finditer(data):
                    count += 1
                    if count <= 50:
                        print(m.group().decode("ascii", errors="ignore")[:120])
        _ok(f"{count} string(s)")
    elif mode == "entropy":
        high = 0
        with open(dump_path, "rb") as fh:
            while True:
                data = fh.read(4096)
                if not data:
                    break
                if _entropy(data) >= 7.0:
                    high += 1
        _ok(f"{high} high-entropy window(s)")
    else:
        ioc_db = {**BUILTIN_IOCS, **_load_custom_rules()}
        hits = 0
        with open(dump_path, "rb") as fh:
            while True:
                data = fh.read(chunk_sz)
                if not data:
                    break
                for patterns in ioc_db.values():
                    for pat in patterns:
                        try:
                            if re.search(pat, data, re.IGNORECASE):
                                hits += 1
                        except re.error:
                            if re.search(re.escape(pat), data, re.IGNORECASE):
                                hits += 1
        _ok(f"{hits} IOC hit(s)")
    return 0

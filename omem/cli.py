from __future__ import annotations

import argparse
import os
from pathlib import Path

from .constants import VERSION
from .logging_setup import logger
from .module_offline import analyse_dump, show_analysis
from .progress_bar import _human_bytes
from .report_files import write_report
from .status_display import _err, _info, _ok

# ═══════════════════════════════════════════════════════════════════════════
#  ENTRY POINT
# ═══════════════════════════════════════════════════════════════════════════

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
    ap.add_argument("--output", metavar="FILE",
                    help="With --offline: save all results; .json, .csv, .html or .txt by the ending")
    ap.add_argument("--list-dumps", action="store_true",
                    help="List dumps under ~/.omem/dumps")
    return ap


def _cli_offline(dump: str, mode: str, output: str = "") -> int:
    """Exit status: 0 good, 1 a file cannot be read or written, 2 no such dump, 3 alerts (mode ioc)."""
    path = Path(os.path.expanduser(dump)).resolve()
    if not path.is_file():
        _err(f"Dump not found: {path}")
        return 2
    try:
        _info(f"Offline {mode} on {path} ({_human_bytes(path.stat().st_size)})")
        facts, headers, rows, hits = analyse_dump(path, mode)
    except OSError as e:
        _err(f"Cannot read the dump: {e}")
        return 1
    show_analysis(mode, facts, rows, hits, 50)
    logger.info("OFFLINE_DONE dump=%s mode=%s rows=%d", path, mode, len(rows))
    if output:
        try:
            write_report(Path(os.path.expanduser(output)), f"Saved dump — {mode}", facts, headers, rows)
        except OSError as e:
            _err(f"Report not saved: {e}")
            return 1
        _ok(f"Report saved → {output}")
    return 3 if hits is not None and hits.total("ALERT") else 0

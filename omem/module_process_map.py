from __future__ import annotations

import json
from datetime import datetime

from .banner import show_banner
from .colours import C, SEP3, c, pause
from .constants import REPORT_DIR
from .input_helpers import _ask, _ask_yn
from .logging_setup import logger
from .process_helpers import _proc_name, get_process_maps, show_processes
from .progress_bar import _human_bytes
from .status_display import _err, _head, _hit, _ok

# ═══════════════════════════════════════════════════════════════════════════
#  MODULE 1 — PROCESS MAP VIEWER
# ═══════════════════════════════════════════════════════════════════════════

def module_process_map():
    show_banner()
    _head("PROCESS MEMORY MAP")

    show_processes()
    pid = _ask("Target PID")
    if not pid.isdigit():
        _err("Invalid PID.")
        pause(); return

    maps = get_process_maps(pid)
    if maps is None:
        _err(f"Cannot access /proc/{pid}/maps — insufficient privileges or PID invalid.")
        pause(); return

    _head(f"Memory Regions for PID {pid}  ({_proc_name(pid)})")
    total_readable = sum(r["size"] for r in maps if "r" in r["perm"])
    print(c(f"  {'START':<18} {'END':<18} {'SIZE':>10}  {'PERM'}  PATH", C.BOLD))
    print(SEP3)

    perm_filter = _ask("Filter by permissions (e.g. r-xp, or blank for all)", "")
    type_filter = _ask("Filter path keyword (e.g. heap, stack, libc, or blank)", "")

    for r in maps:
        if perm_filter and r["perm"] != perm_filter:
            continue
        if type_filter and type_filter.lower() not in r["path"].lower():
            continue
        perm_col = C.GREEN if "x" in r["perm"] else (C.CYAN if "r" in r["perm"] else C.DIM)
        print(f"  {c(hex(r['start']), C.CYAN):<26} "
              f"{c(hex(r['end']), C.DIM):<26} "
              f"{c(_human_bytes(r['size']), C.WHITE):>14}  "
              f"{c(r['perm'], perm_col)}  "
              f"{c(r['path'], C.DIM)}")

    print(SEP3)
    _hit("Total regions",  len(maps))
    _hit("Readable bytes", _human_bytes(total_readable), C.GREEN)

    # Export?
    if _ask_yn("Export map to JSON? (y/n)", "n"):
        ts   = datetime.now().strftime("%Y%m%d_%H%M%S")
        out  = REPORT_DIR / f"procmap_{pid}_{ts}.json"
        out.write_text(json.dumps({
            "pid": pid, "name": _proc_name(pid),
            "time": ts, "regions": maps,
        }, indent=2), encoding="utf-8")
        _ok(f"Map saved → {out}")
        logger.info("PROCMAP_EXPORT pid=%s regions=%d path=%s", pid, len(maps), out)

    logger.info("PROCMAP_VIEW pid=%s regions=%d total_readable=%d",
                pid, len(maps), total_readable)
    pause()


# ═══════════════════════════════════════════════════════════════════════════

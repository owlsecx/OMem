from __future__ import annotations

import re
import shutil
from pathlib import Path

from .colours import C, SEP3, c
from .constants import DUMP_DIR
from .logging_setup import logger
from .progress_bar import _human_bytes
from .status_display import _head, _info, _plain

# ═══════════════════════════════════════════════════════════════════════════
#  PROCESS HELPERS
# ═══════════════════════════════════════════════════════════════════════════

def _list_processes() -> list:
    """Return list of (pid, name, cmdline, user, rss_kb) tuples."""
    procs = []
    for pid_dir in sorted((d for d in Path("/proc").iterdir() if d.name.isdigit()), key=lambda d: int(d.name)):
        pid = pid_dir.name
        try:
            comm  = (pid_dir / "comm").read_text().strip()
            cmd   = (pid_dir / "cmdline").read_bytes().replace(b"\x00", b" ").decode(errors="replace").strip()
            status = (pid_dir / "status").read_text()
            uid   = re.search(r"Uid:\s+(\d+)", status)
            uid   = uid.group(1) if uid else "?"
            vm_rss = re.search(r"VmRSS:\s+(\d+)", status)
            rss   = int(vm_rss.group(1)) if vm_rss else 0
            procs.append((pid, comm, cmd or comm, uid, rss))
        except OSError:                         # ended meanwhile, or not ours
            continue
    return procs


def show_processes(filter_str: str = ""):
    _head("ACTIVE PROCESSES")
    print(c(f"  {'PID':<8} {'NAME':<20} {'RSS':>8}   {'COMMAND'}", C.BOLD))
    print(SEP3)
    procs = _list_processes()
    shown = 0
    for pid, name, cmd, uid, rss in procs:
        if filter_str and filter_str.lower() not in (name + cmd).lower():
            continue
        rss_s = _human_bytes(rss * 1024)
        line  = (f"  {c(pid, C.CYAN):<18} "
                 f"{c(_plain(name), C.WHITE):<28} "
                 f"{c(rss_s, C.LIME):>12}   "
                 f"{c(_plain(cmd)[:50], C.DIM)}")
        print(line)
        shown += 1
    print(SEP3)
    _info(f"{shown} processes listed.")
    logger.info("PROCESS_LIST shown=%d filter=%r", shown, filter_str)


def get_process_maps(pid: str) -> list | None:
    path = Path(f"/proc/{pid}/maps")
    if not path.exists():
        return None
    regions = []
    try:
        for line in path.read_text().splitlines():
            parts = line.split(None, 5)
            m = re.match(r"([0-9a-f]+)-([0-9a-f]+)", parts[0])
            if not m:
                continue
            regions.append({
                "start": int(m.group(1), 16),
                "end":   int(m.group(2), 16),
                "perm":  parts[1] if len(parts) > 1 else "----",
                "path":  parts[5].strip() if len(parts) > 5 else "[anon]",
                "size":  int(m.group(2), 16) - int(m.group(1), 16),
            })
    except OSError:
        return None
    return regions


def _proc_name(pid: str) -> str:
    try:
        return Path(f"/proc/{pid}/comm").read_text().strip()
    except Exception:
        return "unknown"


def _has_enough_space(needed: int) -> bool:
    free = shutil.disk_usage(DUMP_DIR).free
    return needed < free * 0.80


# ═══════════════════════════════════════════════════════════════════════════

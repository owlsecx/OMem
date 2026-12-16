from __future__ import annotations

import json
import os
import shutil
from datetime import datetime

from .banner import show_banner
from .colours import C, SEP, pause
from .config import _cfgi
from .constants import DUMP_DIR, TOOL, VERSION, _safe_proc_name
from .hash_helpers import _hash_file
from .input_helpers import _ask, _ask_yn
from .logging_setup import logger
from .process_helpers import _has_enough_space, _proc_name, get_process_maps, show_processes
from .progress_bar import ProgressBar, _human_bytes
from .status_display import _err, _head, _hit, _info, _ok, _warn

# ═══════════════════════════════════════════════════════════════════════════
#  MODULE 3 — MEMORY DUMP
# ═══════════════════════════════════════════════════════════════════════════

def module_dump():
    show_banner()
    _head("FORENSIC MEMORY DUMP")

    show_processes()
    pid = _ask("Target PID")
    if not pid.isdigit():
        _err("Invalid PID."); pause(); return

    maps = get_process_maps(pid)
    if maps is None:
        _err("Cannot access process memory."); pause(); return

    name     = _proc_name(pid)
    readable = [r for r in maps if "r" in r["perm"] and "vsyscall" not in r["path"]]
    total_sz = sum(r["size"] for r in readable)
    max_gb   = _cfgi("general","max_op_size_gb",8)

    _hit("PID",           pid)
    _hit("Process name",  name)
    _hit("Regions",       len(readable))
    _hit("Estimated size",_human_bytes(total_sz))
    print()

    if total_sz > max_gb * 1024**3:
        _warn(f"Estimated size exceeds safety limit ({max_gb} GB).")
        if not _ask_yn("Continue anyway? (y/n)", "n"):
            pause(); return

    if not _has_enough_space(total_sz):
        free = shutil.disk_usage(DUMP_DIR).free
        _err(f"Insufficient disk space. Need ~{_human_bytes(total_sz)}, "
             f"free: {_human_bytes(free)}.")
        pause(); return

    perm_mask = _ask("Dump permissions filter (r=readable, rx=executable, or 'all')", "r")
    if perm_mask == "all":
        perm_mask = ""

    dry_run = _ask_yn("Dry-run only? (no file written)  (y/n)", "n")

    ts       = datetime.now().strftime("%Y%m%d_%H%M%S")
    safe_nm  = _safe_proc_name(name)
    out_raw  = DUMP_DIR / f"mem_{pid}_{safe_nm}_{ts}.raw"
    out_meta = DUMP_DIR / f"mem_{pid}_{safe_nm}_{ts}_meta.json"
    chunk_sz = _cfgi("general","chunk_size",1048576)

    _info(f"Dumping PID {pid} ({name}) → {out_raw}")
    logger.info("DUMP_START pid=%s name=%s regions=%d bytes=%d dry=%s",
                pid, name, len(readable), total_sz, dry_run)

    pbar      = ProgressBar(total_sz, "Dumping")
    written   = 0
    skipped   = 0
    errors    = 0
    region_log= []

    try:
        ctx = open(out_raw, "wb") if not dry_run else open(os.devnull, "wb")
        with open(f"/proc/{pid}/mem", "rb") as mem, ctx as out:
            for r in readable:
                if perm_mask and not all(p in r["perm"] for p in perm_mask):
                    skipped += r["size"]
                    continue
                mem.seek(r["start"])
                region_written = 0
                pos = r["start"]
                while pos < r["end"]:
                    to_read = min(chunk_sz, r["end"] - pos)
                    try:
                        data = mem.read(to_read)
                    except OSError:
                        data = b"\x00" * to_read
                        errors += 1
                    if not data:
                        break
                    out.write(data)
                    region_written += len(data)
                    written += len(data)
                    pbar.update(len(data))
                    pos += len(data)
                region_log.append({**r, "dumped": region_written})

        pbar.finish()

    except PermissionError:
        _err("Permission denied — run as root.")
        logger.error("DUMP_FAIL pid=%s reason=permission", pid)
        pause(); return
    except Exception as e:
        _err(f"Dump error: {e}")
        logger.error("DUMP_FAIL pid=%s err=%s", pid, e)
        pause(); return

    if dry_run:
        _ok(f"Dry-run complete — {_human_bytes(written)} would have been written.")
        pause(); return

    # Hash
    _info("Computing integrity hashes…")
    hashes = _hash_file(out_raw)

    print()
    print(SEP)
    _ok(f"Dump saved  → {out_raw}")
    _hit("Written",    _human_bytes(written), C.GREEN)
    _hit("Errors",     errors, C.RED if errors else C.DIM)
    _hit("MD5",        hashes["md5"],    C.DIM)
    _hit("SHA-256",    hashes["sha256"], C.CYAN)
    print(SEP)

    # Metadata
    meta = {
        "tool":     TOOL,
        "version":  VERSION,
        "operator": os.environ.get("SUDO_USER", os.getlogin()),
        "time":     ts,
        "pid":      pid,
        "name":     name,
        "regions":  len(readable),
        "written_bytes": written,
        "errors":   errors,
        "hashes":   hashes,
        "dump_file":str(out_raw),
        "region_log": region_log,
    }
    out_meta.write_text(json.dumps(meta, indent=2), encoding="utf-8")
    _ok(f"Metadata    → {out_meta}")
    logger.info("DUMP_DONE pid=%s bytes=%d sha256=%s",
                pid, written, hashes["sha256"])
    pause()


# ═══════════════════════════════════════════════════════════════════════════

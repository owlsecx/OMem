from __future__ import annotations

import re
from datetime import datetime
from pathlib import Path

from .banner import show_banner
from .colours import C, SEP3, c, pause
from .config import _cfgi
from .constants import REPORT_DIR, VERSION
from .input_helpers import _ask, _ask_int, _ask_yn
from .logging_setup import logger
from .process_helpers import _proc_name, get_process_maps, show_processes
from .progress_bar import ProgressBar, _human_bytes
from .status_display import _err, _head, _info, _note, _ok

# ═══════════════════════════════════════════════════════════════════════════
#  MODULE 2 — STRING MINER
# ═══════════════════════════════════════════════════════════════════════════

def module_string_miner():
    show_banner()
    _head("STRING MINER  (ASCII + UTF-16LE)")

    show_processes()
    pid = _ask("Target PID")
    if not pid.isdigit():
        _err("Invalid PID."); pause(); return

    maps = get_process_maps(pid)
    if maps is None:
        _err("Cannot access process memory."); pause(); return

    min_len    = _ask_int("Minimum string length", _cfgi("general","min_string_len",6), 3, 256)
    keyword    = _ask("Keyword filter (empty = all strings)", "").lower()
    show_off   = _ask_yn("Show memory offsets?    (y/n)", "y")
    wide       = _ask_yn("Include UTF-16LE?       (y/n)", "y")
    save_out   = _ask_yn("Save results to file?   (y/n)", "y")
    max_disp   = _ask_int("Max strings to display (0=no limit)",
                          _cfgi("general","max_display_strings",500), 0, 999999)

    chunk_size = _cfgi("general","chunk_size",1048576)
    mem_path   = Path(f"/proc/{pid}/mem")
    name       = _proc_name(pid)

    readable = [r for r in maps if "r" in r["perm"] and "vsyscall" not in r["path"]]
    total_sz  = sum(r["size"] for r in readable)

    _info(f"Scanning PID {pid} ({name}) — {len(readable)} regions, "
          f"{_human_bytes(total_sz)} readable.")
    logger.info("STRING_MINE_START pid=%s name=%s regions=%d bytes=%d keyword=%r",
                pid, name, len(readable), total_sz, keyword)

    results  = []      # [(offset_hex, string)]
    pbar     = ProgressBar(total_sz, "Mining")

    try:
        with open(mem_path, "rb") as mem:
            for r in readable:
                pos = r["start"]
                mem.seek(pos)
                while pos < r["end"]:
                    to_read = min(chunk_size, r["end"] - pos)
                    chunk   = mem.read(to_read)
                    if not chunk:
                        break

                    offset_base = pos
                    # ASCII
                    for m in re.finditer(
                            b"[ -~]{" + str(min_len).encode() + b",}", chunk):
                        s = m.group().decode("ascii", errors="ignore")
                        if not keyword or keyword in s.lower():
                            results.append((hex(offset_base + m.start()), s))

                    # UTF-16LE
                    if wide:
                        for m in re.finditer(
                                b"(?:[ -~]\x00){" + str(min_len).encode() + b",}",
                                chunk):
                            s = m.group().decode("utf-16-le", errors="ignore").rstrip("\x00")
                            if not keyword or keyword in s.lower():
                                results.append((hex(offset_base + m.start()), f"[W] {s}"))

                    pos += len(chunk)
                    pbar.update(len(chunk))

        pbar.finish()

    except PermissionError:
        _err("Permission denied — run as root.")
        logger.error("STRING_MINE_FAIL pid=%s reason=permission", pid)
        pause(); return
    except Exception as e:
        _err(f"Mining error: {e}")
        logger.error("STRING_MINE_FAIL pid=%s err=%s", pid, e)
        pause(); return

    count = len(results)
    _ok(f"Found {c(str(count), C.WHITE)} matching string(s).")

    # Display
    display_limit = count if max_disp == 0 else min(max_disp, count)
    if display_limit > 0:
        print()
        print(SEP3)
        for off, s in results[:display_limit]:
            off_s = c(f"{off:<18}", C.DIM) if show_off else ""
            print(f"  {c('[MATCH]', C.LIME)} {off_s} {c(s[:120], C.WHITE)}")
        if count > display_limit:
            _note(f"… {count - display_limit} more results (see output file).")
        print(SEP3)

    if save_out and results:
        ts  = datetime.now().strftime("%Y%m%d_%H%M%S")
        out = REPORT_DIR / f"strings_{pid}_{ts}.txt"
        with open(out, "w", encoding="utf-8") as f:
            f.write(f"# OMem {VERSION} | PID {pid} ({name}) | {ts}\n")
            f.write(f"# Keyword: {keyword!r} | Min-len: {min_len} | "
                    f"Wide: {wide} | Found: {count}\n\n")
            for off, s in results:
                f.write(f"{off:<18}  {s}\n" if show_off else f"{s}\n")
        _ok(f"Results saved → {out}")
        logger.info("STRING_MINE_DONE pid=%s count=%d path=%s", pid, count, out)
    else:
        logger.info("STRING_MINE_DONE pid=%s count=%d (not saved)", pid, count)

    pause()


# ═══════════════════════════════════════════════════════════════════════════

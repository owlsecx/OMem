from __future__ import annotations

from .banner import show_banner
from .colours import C, SEP3, c, pause
from .config import _cfgb, _cfgi
from .input_helpers import _ask, _ask_int, _ask_yn
from .logging_setup import logger
from .memscan import readable_regions, region_pieces, search, string_patterns, text_of
from .process_helpers import _proc_name, get_process_maps, show_processes
from .progress_bar import ProgressBar, _human_bytes
from .report_files import save_reports
from .status_display import _err, _head, _info, _note, _ok, _plain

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
    show_off   = _ask_yn("Show memory offsets?    (y/n)", "y" if _cfgb("general", "show_offsets") else "n")
    wide       = _ask_yn("Include UTF-16LE?       (y/n)", "y" if _cfgb("general", "wide_strings") else "n")
    save_out   = _ask_yn("Save results to file?   (y/n)", "y")
    max_disp   = _ask_int("Max strings to display (0=no limit)",
                          _cfgi("general","max_display_strings",500), 0, 999999)

    chunk_size = _cfgi("general", "chunk_size", 1048576)
    name       = _proc_name(pid)

    readable  = readable_regions(maps)
    total_sz  = sum(r["size"] for r in readable)

    _info(f"Scanning PID {pid} ({_plain(name)}) — {len(readable)} regions, "
          f"{_human_bytes(total_sz)} readable.")
    logger.info("STRING_MINE_START pid=%s name=%s regions=%d bytes=%d keyword=%r",
                pid, name, len(readable), total_sz, keyword)

    results  = []      # [address, kind, string, region]
    pbar     = ProgressBar(total_sz, "Mining")

    try:
        with open(f"/proc/{pid}/mem", "rb", buffering=0) as mem:
            for r in readable:
                for kind, at, raw in search(region_pieces(mem, r, chunk_size), string_patterns(min_len, wide)):
                    s = text_of(kind, raw)
                    if not keyword or keyword in s.lower():
                        results.append([hex(at), kind, s, r["path"]])
                pbar.update(r["size"])
        pbar.finish()

    except OSError as e:
        _err(f"Cannot read the memory: {e.strerror or e}" + (" — run as root." if isinstance(e, PermissionError) else ""))
        logger.error("STRING_MINE_FAIL pid=%s err=%s", pid, e)
        pause(); return

    count = len(results)
    _ok(f"Found {c(str(count), C.WHITE)} matching string(s).")

    # Display
    display_limit = count if max_disp == 0 else min(max_disp, count)
    if display_limit > 0:
        print()
        print(SEP3)
        for off, kind, s, _region in results[:display_limit]:
            off_s = c(f"{off:<18}", C.DIM) if show_off else ""
            s = ("[W] " if kind == "wide" else "") + s
            print(f"  {c('[MATCH]', C.LIME)} {off_s} {c(s[:120], C.WHITE)}")
        if count > display_limit:
            _note(f"… {count - display_limit} more results (see output file).")
        print(SEP3)

    logger.info("STRING_MINE_DONE pid=%s count=%d", pid, count)
    if save_out and results:
        save_reports(f"strings_{pid}", "Strings", {"pid": pid, "process": name, "keyword": keyword or "-", "minimum_length": min_len, "found": count},
                     ["Offset", "Kind", "String", "Region"], results, text=True)

    pause()


# ═══════════════════════════════════════════════════════════════════════════

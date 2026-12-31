from __future__ import annotations

import math
from collections import Counter

from .banner import show_banner
from .colours import C, SEP, SEP3, c, pause
from .input_helpers import _ask, _ask_int, _ask_yn
from .logging_setup import logger
from .memscan import readable_regions, region_pieces
from .process_helpers import _proc_name, get_process_maps, show_processes
from .progress_bar import ProgressBar, _human_bytes
from .report_files import save_reports
from .status_display import _err, _head, _hit, _info, _plain

# ═══════════════════════════════════════════════════════════════════════════
#  MODULE 4 — ENTROPY ANALYSER
# ═══════════════════════════════════════════════════════════════════════════

def _entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counter = Counter(data)
    total   = len(data)
    return -sum((n/total) * math.log2(n/total) for n in counter.values())


def module_entropy():
    show_banner()
    _head("ENTROPY ANALYSER")
    _info("High entropy (>7.0) may indicate encryption, packing, or shellcode.")
    print()

    show_processes()
    pid = _ask("Target PID")
    if not pid.isdigit():
        _err("Invalid PID."); pause(); return

    maps = get_process_maps(pid)
    if maps is None:
        _err("Cannot access process memory."); pause(); return

    name        = _proc_name(pid)
    try:
        threshold = float(_ask("Entropy threshold to flag (0.0–8.0)", "7.0"))
    except ValueError:
        _err("Not a number."); pause(); return
    sample_size = _ask_int("Sample size per region (KB)", 64, 4, 8192) * 1024
    perm_filter = _ask("Region permission filter (e.g. r-xp, or blank for readable)", "")
    save_out    = _ask_yn("Save the results? (y/n)", "y")

    readable    = readable_regions(maps)
    if perm_filter:
        readable = [r for r in readable if r["perm"] == perm_filter]

    _info(f"Sampling {len(readable)} regions from PID {pid} ({name})…")
    logger.info("ENTROPY_START pid=%s name=%s regions=%d", pid, name, len(readable))

    results   = []
    flagged   = 0
    unread    = 0
    pbar      = ProgressBar(len(readable), "Scanning")

    try:
        with open(f"/proc/{pid}/mem", "rb", buffering=0) as mem:
            for r in readable:
                data = b""
                for _at, piece, _last in region_pieces(mem, {**r, "end": min(r["end"], r["start"] + sample_size)}, 1048576):
                    data += piece
                if not data:                    # not readable: no value instead of 0.0
                    unread += 1
                    pbar.update(1)
                    continue
                ent = _entropy(data)
                entry = {
                    "start": hex(r["start"]),
                    "end":   hex(r["end"]),
                    "perm":  r["perm"],
                    "path":  r["path"],
                    "size":  _human_bytes(r["size"]),
                    "entropy": round(ent, 4),
                    "flagged": ent >= threshold,
                }
                results.append(entry)
                if ent >= threshold:
                    flagged += 1
                pbar.update(1)
        pbar.finish()

    except PermissionError:
        _err("Permission denied."); pause(); return
    except OSError as e:
        _err(f"Error: {e}"); pause(); return

    # Sort by entropy desc
    results.sort(key=lambda x: x["entropy"], reverse=True)

    print()
    print(SEP)
    _head(f"ENTROPY RESULTS — PID {pid} ({name})")
    print(c(f"  {'REGION':<22} {'PERM'}  {'SIZE':>8}  {'ENTROPY':>8}  PATH", C.BOLD))
    print(SEP3)
    for r in results[:60]:
        ent_col = C.RED if r["flagged"] else (C.YELLOW if r["entropy"] > 5.0 else C.DIM)
        flag    = c(" ◄ HIGH", C.RED + C.BOLD) if r["flagged"] else ""
        ent_str = f"{r['entropy']:.4f}"
        print(f"  {c(r['start'], C.CYAN):<30} "
              f"{c(r['perm'], C.DIM)}  "
              f"{c(r['size'], C.DIM):>12}  "
              f"{c(ent_str, ent_col):>16}  "
              f"{c(_plain(r['path'])[:30], C.DIM)}{flag}")
    print(SEP3)
    _hit("Regions scanned", len(results))
    if unread:
        _hit("Not readable", unread, C.YELLOW)
    _hit("Flagged regions", flagged, C.RED if flagged else C.GREEN)

    logger.info("ENTROPY_DONE pid=%s flagged=%d", pid, flagged)
    if save_out:
        save_reports(f"entropy_{pid}", "Entropy", {"pid": pid, "process": name, "threshold": threshold, "sample": _human_bytes(sample_size) + " per region",
                                                   "flagged": flagged, "regions": len(results), "not_readable": unread},
                     ["Flagged", "Entropy", "Start", "End", "Perm", "Size", "Path"],
                     [["yes" if r["flagged"] else "", r["entropy"], r["start"], r["end"], r["perm"], r["size"], r["path"]] for r in results])
    pause()


# ═══════════════════════════════════════════════════════════════════════════

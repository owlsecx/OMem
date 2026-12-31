from __future__ import annotations

from .banner import show_banner
from .colours import C, c, pause
from .input_helpers import _ask
from .logging_setup import logger
from .process_helpers import _proc_name, get_process_maps, show_processes
from .progress_bar import _human_bytes
from .status_display import _err, _head, _info, _warn

# ═══════════════════════════════════════════════════════════════════════════
#  MODULE 7 — HEAP / STACK INSPECTOR
# ═══════════════════════════════════════════════════════════════════════════

def module_heap_inspect():
    show_banner()
    _head("HEAP / STACK INSPECTOR")

    show_processes()
    pid = _ask("Target PID")
    if not pid.isdigit():
        _err("Invalid PID."); pause(); return

    maps = get_process_maps(pid)
    if maps is None:
        _err("Cannot access process memory."); pause(); return

    name    = _proc_name(pid)
    special = {"heap": [], "stack": [], "vdso": [], "vsyscall": [], "anon": []}

    for r in maps:
        p = r["path"].lower()
        if "heap"     in p: special["heap"].append(r)
        elif "stack"  in p: special["stack"].append(r)
        elif "vdso"   in p: special["vdso"].append(r)
        elif "vsyscall" in p: special["vsyscall"].append(r)
        elif "anon"   in p or r["path"] == "[anon]":
            special["anon"].append(r)

    print()
    for cat, regions in special.items():
        if not regions:
            continue
        total = sum(r["size"] for r in regions)
        print(c(f"  ┌─ [{cat.upper()}]  {len(regions)} region(s)  "
                f"({_human_bytes(total)})", C.YELLOW + C.BOLD))
        for r in regions[:10]:
            exec_flag = c(" [EXEC]", C.RED + C.BOLD) if "x" in r["perm"] else ""
            print(f"    {c(hex(r['start']), C.CYAN)} – {c(hex(r['end']), C.DIM)}"
                  f"  {c(r['perm'], C.WHITE)}"
                  f"  {c(_human_bytes(r['size']), C.DIM)}"
                  f"{exec_flag}")
        print()

    # Executable anonymous regions = suspicious
    exec_anon = [r for r in special["anon"] if "x" in r["perm"]]
    both = [r for r in exec_anon if "w" in r["perm"]]
    if both:
        _warn(f"{len(both)} ANONYMOUS region(s) are writable AND executable — "
              "injected code, or the JIT compiler of a browser or interpreter.")
    if exec_anon:
        _info(f"{len(exec_anon)} executable anonymous region(s):")
        for r in exec_anon:
            print(c(f"  ⚠  {hex(r['start'])} – {hex(r['end'])}  "
                    f"{r['perm']}  {_human_bytes(r['size'])}", C.RED))

    logger.info("HEAP_INSPECT pid=%s exec_anon=%d", pid, len(exec_anon))
    pause()



# ═══════════════════════════════════════════════════════════════════════════

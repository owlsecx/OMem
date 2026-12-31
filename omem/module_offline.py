from __future__ import annotations

import os
from pathlib import Path

from .banner import show_banner
from .colours import C, SEP3, c, pause
from .config import _cfgb, _cfgi
from .constants import DUMP_DIR, _safe_proc_name
from .input_helpers import _ask, _ask_yn
from .logging_setup import logger
from .memscan import file_pieces, search, string_patterns, text_of
from .module_entropy import _entropy
from .module_ioc import BUILTIN_IOCS, IocHits, _load_custom_rules, compile_rules
from .progress_bar import _human_bytes
from .report_files import save_reports
from .status_display import _err, _head, _hit, _info, _note, _ok, _warn

# ═══════════════════════════════════════════════════════════════════════════
#  MODULE — OFFLINE DUMP ANALYSER
# ═══════════════════════════════════════════════════════════════════════════

def analyse_dump(path: Path, mode: str):
    """(facts, headers, rows, IocHits or None) of a saved dump; raises OSError."""
    size  = path.stat().st_size
    step  = _cfgi("general", "chunk_size", 1048576)
    facts = {"dump": str(path), "size_bytes": size}
    if mode == "strings":
        kinds = string_patterns(_cfgi("general", "min_string_len", 6), _cfgb("general", "wide_strings"))
        rows  = [[hex(at), kind, text_of(kind, raw)] for kind, at, raw in search(file_pieces(path, step), kinds)]
        rows.sort(key=lambda r: int(r[0], 16))
        return {**facts, "strings": len(rows)}, ["Offset", "Kind", "String"], rows, None
    if mode == "entropy":
        rows = []
        for at, data, _last in file_pieces(path, 4096):
            e = _entropy(data)
            if e >= 7.0:
                rows.append([hex(at), round(e, 3), len(data)])
        return {**facts, "high_windows": len(rows), "windows": -(-size // 4096)}, ["Offset", "Entropy", "Bytes"], rows, None
    db   = {**BUILTIN_IOCS, **_load_custom_rules()}
    hits = IocHits(db)
    for (rule, _i), at, raw in search(file_pieces(path, step), compile_rules(db)):
        hits.add(rule, at, raw)
    return {**facts, **hits.facts()}, hits.headers, hits.rows, hits


def show_analysis(mode: str, facts: dict, rows: list, hits, shown: int = 40) -> None:
    if mode == "ioc":
        hits.show()
        return
    if mode == "strings":
        _ok(f"{len(rows)} string(s)")
        for at, kind, text in rows[:shown]:
            print(f"  {c(at, C.DIM)}  {c(('[W] ' if kind == 'wide' else '') + text[:120], C.WHITE)}")
    else:
        _ok(f"{len(rows)} high-entropy window(s) of {facts['windows']} (≥7.0)")
        for at, e, size in rows[:shown]:
            print(f"  {c(at, C.DIM)}  H={c(e, C.RED)}  {size}B")
    if len(rows) > shown:
        _note(f"… {len(rows) - shown} more in a saved report")


def module_offline_dump():
    """Analyse a previously captured .raw dump without a live PID."""
    show_banner()
    _head("OFFLINE DUMP ANALYSER")
    _info("Mine strings / entropy / IOCs from a saved .raw dump file.")
    print()

    dumps = sorted(DUMP_DIR.glob("*.raw"), reverse=True)[:20]
    if dumps:
        print(c(f"  {'#':<5} {'SIZE':>10}   NAME", C.BOLD))
        print(SEP3)
        for i, d in enumerate(dumps, 1):
            print(f"  {c(str(i), C.GREEN):<13} "
                  f"{c(_human_bytes(d.stat().st_size), C.DIM):>14}   "
                  f"{c(d.name, C.WHITE)}")
        print(SEP3)
    path_in = _ask("Dump path or # from list", "")
    if not path_in:
        return
    if path_in.isdigit() and dumps:
        idx = int(path_in) - 1
        if idx < 0 or idx >= len(dumps):
            _err("Out of range."); pause(); return
        dump_path = dumps[idx]
    else:
        # Allow paths under DUMP_DIR or absolute existing files the operator owns
        candidate = Path(os.path.expanduser(path_in)).resolve()
        if not candidate.is_file():
            _err(f"File not found: {candidate}"); pause(); return
        # Prefer staying under DUMP_DIR; warn otherwise
        try:
            candidate.relative_to(DUMP_DIR.resolve())
        except ValueError:
            _warn("Path is outside the default dump directory — proceed with care.")
            if not _ask_yn("Continue? (y/n)", "n"):
                pause(); return
        dump_path = candidate

    size = dump_path.stat().st_size
    _hit("Dump", dump_path.name)
    _hit("Size", _human_bytes(size))
    print()

    mode = {"1": "strings", "2": "entropy", "3": "ioc"}.get(_ask("Mode: [1] strings  [2] entropy  [3] IOC scan", "1"))
    if not mode:
        _err("Invalid mode."); pause(); return
    try:
        facts, headers, rows, hits = analyse_dump(dump_path, mode)
    except OSError as e:
        _err(f"Cannot read the dump: {e}"); pause(); return
    show_analysis(mode, facts, rows, hits)
    logger.info("OFFLINE_DONE dump=%s mode=%s rows=%d", dump_path, mode, len(rows))
    if rows and _ask_yn("Save reports? (y/n)", "y"):
        save_reports(f"offline_{mode}_{_safe_proc_name(dump_path.stem)}", f"Saved dump — {mode}", facts, headers, rows, text=mode == "strings")
    pause()


# ═══════════════════════════════════════════════════════════════════════════

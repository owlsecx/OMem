from __future__ import annotations

import json
import os
import re
from collections import defaultdict
from datetime import datetime
from pathlib import Path

from .banner import show_banner
from .colours import C, SEP3, c, pause
from .config import _cfgi
from .constants import DUMP_DIR, REPORT_DIR, TOOL, VERSION
from .input_helpers import _ask, _ask_yn
from .logging_setup import logger
from .module_entropy import _entropy
from .module_ioc import BUILTIN_IOCS, _load_custom_rules
from .progress_bar import ProgressBar, _human_bytes
from .status_display import _err, _head, _hit, _info, _note, _ok, _warn

# ═══════════════════════════════════════════════════════════════════════════
#  MODULE — OFFLINE DUMP ANALYSER (v1.1)
# ═══════════════════════════════════════════════════════════════════════════

def module_offline_dump():
    """Analyse a previously captured .raw dump without a live PID."""
    show_banner()
    _head("OFFLINE DUMP ANALYSER  (v1.1)")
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

    mode = _ask("Mode: [1] strings  [2] entropy  [3] IOC scan", "1")
    chunk_sz = _cfgi("general", "chunk_size", 1048576)
    min_len  = _cfgi("general", "min_string_len", 6)
    results  = []

    if mode == "1":
        ascii_re = re.compile(rb"[\x20-\x7e]{" + str(min_len).encode() + rb",}")
        pbar = ProgressBar(size, "Mining")
        with open(dump_path, "rb") as fh:
            offset = 0
            while True:
                data = fh.read(chunk_sz)
                if not data:
                    break
                for m in ascii_re.finditer(data):
                    s = m.group().decode("ascii", errors="ignore")
                    results.append({"offset": hex(offset + m.start()), "string": s[:200]})
                offset += len(data)
                pbar.update(len(data))
        pbar.finish()
        _ok(f"Extracted {len(results)} string(s)")
        for r in results[:40]:
            print(f"  {c(r['offset'], C.DIM)}  {c(r['string'][:90], C.WHITE)}")
        if len(results) > 40:
            _note(f"… {len(results)-40} more")
    elif mode == "2":
        window = 4096
        high = []
        pbar = ProgressBar(size, "Entropy")
        with open(dump_path, "rb") as fh:
            offset = 0
            while True:
                data = fh.read(window)
                if not data:
                    break
                e = _entropy(data)
                if e >= 7.0:
                    high.append({"offset": hex(offset), "entropy": round(e, 3), "size": len(data)})
                offset += len(data)
                pbar.update(len(data))
        pbar.finish()
        _ok(f"{len(high)} high-entropy window(s) (≥7.0)")
        for h in high[:30]:
            print(f"  {c(h['offset'], C.DIM)}  H={c(h['entropy'], C.RED)}  {h['size']}B")
        results = high
    else:
        custom = _load_custom_rules()
        ioc_db = {**BUILTIN_IOCS, **custom}
        hits = defaultdict(list)
        pbar = ProgressBar(size, "IOC")
        with open(dump_path, "rb") as fh:
            offset = 0
            while True:
                data = fh.read(chunk_sz)
                if not data:
                    break
                for rule_name, patterns in ioc_db.items():
                    for pat in patterns:
                        try:
                            compiled = re.compile(pat, re.IGNORECASE)
                        except re.error:
                            compiled = re.compile(re.escape(pat), re.IGNORECASE)
                        for m in compiled.finditer(data):
                            preview = data[m.start():m.start()+64].decode(errors="replace")
                            hits[rule_name].append((hex(offset + m.start()), preview))
                offset += len(data)
                pbar.update(len(data))
        pbar.finish()
        if not hits:
            _ok("No IOC matches.")
        else:
            _warn(f"{sum(len(v) for v in hits.values())} match(es)")
            for rule, matches in hits.items():
                print(c(f"  ┌─ {rule} ({len(matches)})", C.RED + C.BOLD))
                for off, prev in matches[:5]:
                    print(f"    {c(off, C.DIM)} {c(prev[:80], C.YELLOW)}")
        results = {k: [{"offset": o, "preview": p} for o, p in v] for k, v in hits.items()}

    if results and _ask_yn("Save JSON report? (y/n)", "y"):
        ts = datetime.now().strftime("%Y%m%d_%H%M%S")
        out = REPORT_DIR / f"offline_{dump_path.stem}_{ts}.json"
        out.write_text(json.dumps({
            "tool": TOOL, "version": VERSION, "mode": mode,
            "dump": str(dump_path), "size": size, "results": results
            if not isinstance(results, dict) else results,
        }, indent=2, default=str), encoding="utf-8")
        _ok(f"Report → {out}")
        logger.info("OFFLINE_DONE dump=%s mode=%s", dump_path, mode)
    pause()


# ═══════════════════════════════════════════════════════════════════════════

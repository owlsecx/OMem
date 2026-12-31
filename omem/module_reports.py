from __future__ import annotations

import json

from .banner import show_banner
from .colours import C, SEP3, c, pause
from .constants import DUMP_DIR, REPORT_DIR
from .input_helpers import _ask
from .progress_bar import _human_bytes
from .status_display import _err, _head, _hit, _info, _plain

# ═══════════════════════════════════════════════════════════════════════════
#  MODULE 8 — REPORT BROWSER
# ═══════════════════════════════════════════════════════════════════════════

def module_reports():
    show_banner()
    _head("FORENSIC REPORT BROWSER")

    reports = sorted(REPORT_DIR.glob("*.json"), reverse=True)
    dumps   = sorted(DUMP_DIR.glob("*.raw"), reverse=True)

    if not reports and not dumps:
        _info("No reports or dumps found.")
        pause(); return

    print(c(f"  {'#':<5} {'TYPE':<16} {'SIZE':>10}   NAME", C.BOLD))
    print(SEP3)
    items = [(r, "report") for r in reports[:30]] + [(d, "dump") for d in dumps[:10]]
    for i, (p, kind) in enumerate(items, 1):
        col  = C.CYAN if kind == "report" else C.YELLOW
        size = _human_bytes(p.stat().st_size)
        print(f"  {c(str(i), C.GREEN):<13} "
              f"{c(kind, col):<24} "
              f"{c(size, C.DIM):>14}   "
              f"{c(p.name, C.WHITE)}")

    print(SEP3)
    num = _ask("View item number (or Enter to skip)", "")
    if not num or not num.isdigit():
        return
    idx = int(num) - 1
    if idx < 0 or idx >= len(items):
        _err("Out of range."); pause(); return

    p, kind = items[idx]
    if kind == "report":
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
            text = json.dumps(data, indent=2)
            # Page it
            lines = text.splitlines()
            page  = 0
            ps    = 40
            while True:
                for l in lines[page*ps:(page+1)*ps]:
                    print(_plain(l))
                if (page+1)*ps >= len(lines):
                    break
                if input(c("\n  [↩] next page / q to quit > ", C.DIM)).lower() == "q":
                    break
                page += 1
        except (OSError, ValueError) as e:
            _err(f"Cannot read report: {e}")
    else:
        _info(f"Raw dump: {p}")
        _info(f"Size:     {_human_bytes(p.stat().st_size)}")
        meta_p = p.with_suffix("").parent / (p.stem + "_meta.json")
        if meta_p.exists():
            _info(f"Metadata: {meta_p}")
            try:
                meta = json.loads(meta_p.read_text())
                _hit("SHA-256", meta.get("hashes", {}).get("sha256", "N/A"), C.CYAN)
            except Exception:
                pass
    pause()


# ═══════════════════════════════════════════════════════════════════════════

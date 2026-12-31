from __future__ import annotations

import csv
import json
import platform
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List

from .constants import DEV, REPORT_DIR, SITE, TOOL, VERSION
from .htmlkit import html_page, html_search, html_table, html_tiles
from .logging_setup import logger
from .status_display import _err, _note, _ok

# ═══════════════════════════════════════════════════════════════
#  REPORTS — JSON, CSV, HTML, TXT
# ═══════════════════════════════════════════════════════════════

_PAGE_ROWS = 20000                              # a browser does not like more


def write_report(path: Path, title: str, facts: Dict[str, Any], headers: List[str], rows: List[List[Any]]) -> None:
    """One report; the ending of the name decides the format. Raises OSError."""
    if path.suffix == ".json":
        text = json.dumps({"tool": TOOL, "version": VERSION, "time": datetime.now().isoformat(timespec="seconds"), "report": title, **facts,
                           "results": [dict(zip([h.lower() for h in headers], r)) for r in rows]}, indent=2, ensure_ascii=False)
    elif path.suffix in (".html", ".htm"):
        shown = rows[:_PAGE_ROWS]
        body = html_tiles([(k.replace("_", " ").capitalize(), str(v), "") for k, v in facts.items() if isinstance(v, (int, float))])
        body += "<h2>Results</h2>" + (html_search("Filter…") + html_table(headers, shown, True) if shown else "<p>nothing found</p>")
        note = f"the first {_PAGE_ROWS:,} of {len(rows):,} rows; the JSON and CSV files hold all" if len(rows) > len(shown) else ""
        text = html_page(TOOL, VERSION, f"{DEV} · {SITE}", title, [("Host", platform.node()), ("Time", datetime.now().strftime("%Y-%m-%d %H:%M:%S")),
                         *((k.replace("_", " ").capitalize(), v) for k, v in facts.items() if isinstance(v, str))], body, note)
    elif path.suffix == ".csv":
        with open(path, "w", newline="", encoding="utf-8", errors="backslashreplace") as fh:
            writer = csv.writer(fh)
            writer.writerow([h.lower() for h in headers])
            writer.writerows(rows)
        return
    else:
        text = "".join([f"# {TOOL} {VERSION} | {title}\n", *(f"# {k}: {v}\n" for k, v in facts.items()), "\n",
                        *("  ".join(str(c) for c in r) + "\n" for r in rows)])
    path.write_text(text, encoding="utf-8", errors="backslashreplace")


def save_reports(stem: str, title: str, facts: Dict[str, Any], headers: List[str], rows: List[List[Any]], text: bool = False) -> None:
    """JSON, CSV and HTML (and TXT) side by side in the reports directory."""
    base = f"{stem}_{datetime.now().strftime('%Y%m%d_%H%M%S')}"
    n = 1
    while (REPORT_DIR / f"{base}.json").exists():
        n += 1
        base = f"{base.rsplit('#', 1)[0]}#{n}"
    try:
        for ending in (".json", ".csv", ".html") + ((".txt",) if text else ()):
            write_report(REPORT_DIR / (base + ending), title, facts, headers, rows)
    except OSError as e:
        _err(f"Report not saved: {e}")
        logger.error("REPORT_FAIL %s: %s", stem, e)
        return
    _ok(f"Reports saved → {REPORT_DIR / base}.json")
    _note("the same as .csv and .html" + (" and .txt" if text else ""))
    logger.info("REPORT %s rows=%d", REPORT_DIR / base, len(rows))

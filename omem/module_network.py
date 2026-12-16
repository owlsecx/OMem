from __future__ import annotations

import json
import re
from collections import defaultdict
from datetime import datetime

from .banner import show_banner
from .colours import C, SEP, c, pause
from .config import _cfgi
from .constants import REPORT_DIR
from .input_helpers import _ask, _ask_yn
from .logging_setup import logger
from .process_helpers import _list_processes, _proc_name, get_process_maps, show_processes
from .progress_bar import _human_bytes
from .status_display import _err, _head, _info, _ok

# ═══════════════════════════════════════════════════════════════════════════
#  MODULE 5 — NETWORK ARTEFACT EXTRACTOR
# ═══════════════════════════════════════════════════════════════════════════

_RE_IPV4     = re.compile(rb"(?<!\d)(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})(?!\d)")
_RE_URL      = re.compile(rb"https?://[^\x00-\x1f\x7f ]{8,256}")
_RE_HOSTNAME = re.compile(rb"(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+"
                           rb"(?:com|org|net|io|gov|edu|co|uk|de|ru|cn|xyz|app|dev|local)"
                           rb"(?:[/\x00\s]|$)", re.IGNORECASE)
_RE_EMAIL    = re.compile(rb"[a-zA-Z0-9._%+\-]{3,64}@[a-zA-Z0-9.\-]{3,128}"
                           rb"\.[a-zA-Z]{2,10}")
_RE_CRYPTO   = re.compile(rb"(?:1[0-9A-Za-z]{25,34}|bc1[a-zA-Z0-9]{6,87}|"
                           rb"0x[0-9a-fA-F]{40})")  # BTC / ETH


def _is_private_ip(ip_str: str) -> bool:
    parts = ip_str.split(".")
    if len(parts) != 4:
        return False
    try:
        o = [int(p) for p in parts]
    except ValueError:
        return False
    return (o[0] == 10 or
            (o[0] == 172 and 16 <= o[1] <= 31) or
            (o[0] == 192 and o[1] == 168) or
            o[0] == 127)


def module_network_artefacts():
    show_banner()
    _head("NETWORK ARTEFACT EXTRACTOR")
    _info("Extracts IPs, URLs, hostnames, emails, and crypto addresses from memory.")
    print()

    show_processes()
    pid = _ask("Target PID (or 'all' for full scan — slow)", "")
    if pid == "all":
        procs = [p for p, *_ in _list_processes()]
    elif pid.isdigit():
        procs = [pid]
    else:
        _err("Invalid input."); pause(); return

    skip_private = _ask_yn("Exclude RFC-1918 / loopback IPs? (y/n)", "y")
    save_out     = _ask_yn("Export results to JSON?           (y/n)", "y")
    chunk_sz     = _cfgi("general","chunk_size",1048576)

    all_results  = defaultdict(set)   # pid → {"ips":set, "urls":set, …}
    total_scanned = 0

    for target_pid in procs:
        maps = get_process_maps(target_pid)
        if maps is None:
            continue
        readable = [r for r in maps if "r" in r["perm"] and "vsyscall" not in r["path"]]
        total_sz = sum(r["size"] for r in readable)

        found = {"ips": set(), "urls": set(), "hosts": set(),
                 "emails": set(), "crypto": set()}

        try:
            with open(f"/proc/{target_pid}/mem", "rb") as mem:
                for r in readable:
                    mem.seek(r["start"])
                    pos = r["start"]
                    while pos < r["end"]:
                        data = mem.read(min(chunk_sz, r["end"] - pos))
                        if not data: break

                        for m in _RE_IPV4.finditer(data):
                            ip = m.group(1).decode()
                            if skip_private and _is_private_ip(ip): continue
                            octets = ip.split(".")
                            if all(0 <= int(o) <= 255 for o in octets):
                                found["ips"].add(ip)

                        for m in _RE_URL.finditer(data):
                            found["urls"].add(m.group().decode(errors="replace")[:256])

                        for m in _RE_HOSTNAME.finditer(data):
                            found["hosts"].add(m.group().rstrip(b"\x00\r\n /").decode(errors="replace"))

                        for m in _RE_EMAIL.finditer(data):
                            found["emails"].add(m.group().decode(errors="replace"))

                        for m in _RE_CRYPTO.finditer(data):
                            found["crypto"].add(m.group().decode(errors="replace"))

                        pos += len(data)
                        total_scanned += len(data)

        except (PermissionError, FileNotFoundError):
            continue
        except Exception as e:
            logger.warning("NET_ARTEFACT pid=%s err=%s", target_pid, e)

        all_results[target_pid] = found
        name = _proc_name(target_pid)
        print()
        _head(f"PID {target_pid}  ({name})")
        for cat, items in found.items():
            if items:
                col = {"ips":C.RED,"urls":C.CYAN,"hosts":C.YELLOW,
                       "emails":C.MAGENTA,"crypto":C.LIME}.get(cat, C.WHITE)
                print(f"  {c(cat.upper()+':', C.BOLD+col)}")
                for item in sorted(items)[:50]:
                    print(f"    {c(item, col)}")

    print()
    print(SEP)
    _info(f"Scanned {_human_bytes(total_scanned)} across {len(procs)} process(es).")

    if save_out:
        ts  = datetime.now().strftime("%Y%m%d_%H%M%S")
        out = REPORT_DIR / f"network_artefacts_{ts}.json"
        # Convert sets to sorted lists for JSON
        serial = {pid: {k: sorted(v) for k, v in res.items()}
                  for pid, res in all_results.items()}
        out.write_text(json.dumps({"time": ts, "results": serial}, indent=2),
                       encoding="utf-8")
        _ok(f"Report saved → {out}")
        logger.info("NET_ARTEFACT_DONE pids=%s path=%s", list(all_results.keys()), out)
    pause()


# ═══════════════════════════════════════════════════════════════════════════

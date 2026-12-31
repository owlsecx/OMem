from __future__ import annotations

import hashlib
import re

from .banner import show_banner
from .colours import C, SEP, c, pause
from .config import _cfgi
from .input_helpers import _ask, _ask_yn
from .logging_setup import logger
from .memscan import private_regions, region_pieces, search
from .process_helpers import _list_processes, _proc_name, get_process_maps, show_processes
from .progress_bar import _human_bytes
from .report_files import save_reports
from .status_display import _err, _head, _info, _note

# ═══════════════════════════════════════════════════════════════════════════
#  MODULE 5 — NETWORK ARTEFACT EXTRACTOR
# ═══════════════════════════════════════════════════════════════════════════

_RE_NET = {
    "ips":    re.compile(rb"(?<![\d.])(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?![\d.])"),
    "urls":   re.compile(rb"https?://[!-~]{8,256}"),
    "hosts":  re.compile(rb"(?<![a-zA-Z0-9.@_-])(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+"
                         rb"(?:com|org|net|io|gov|edu|co|uk|de|ru|cn|xyz|app|dev|local)(?=[/:\x00\s\"']|$)", re.IGNORECASE),
    "emails": re.compile(rb"[a-zA-Z0-9._%+\-]{3,64}@(?:[a-zA-Z0-9\-]{1,63}\.){1,4}[a-zA-Z]{2,10}(?![a-zA-Z0-9.-])"),
    "crypto": re.compile(rb"(?<![0-9A-Za-z])(?:[13][1-9A-HJ-NP-Za-km-z]{25,34}|bc1[02-9ac-hj-np-z]{38,59}|0x[0-9a-fA-F]{40})(?![0-9A-Za-z])"),
}
_B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_B32 = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"


def is_crypto_address(text: str) -> bool:
    """A Bitcoin address carries a checksum: without it, it is just some text."""
    if text.startswith("0x"):
        return len(set(text[2:].lower())) > 6
    if text.startswith("bc1"):
        check = 1
        for v in [3, 3, 0, 2, 3, *(_B32.index(ch) for ch in text[3:])]:
            top = check >> 25
            check = (check & 0x1ffffff) << 5 ^ v
            for i, g in enumerate((0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3)):
                check ^= g if top >> i & 1 else 0
        return check in (1, 0x2bc830a3)
    number = 0
    for ch in text:
        number = number * 58 + _B58.index(ch)
    if number >> 200:
        return False
    raw = number.to_bytes(25, "big")
    return hashlib.sha256(hashlib.sha256(raw[:21]).digest()).digest()[:4] == raw[21:]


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
            (o[0] == 169 and o[1] == 254) or
            o[0] in (0, 127) or o[0] >= 224)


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
    save_out     = _ask_yn("Save the results?                 (y/n)", "y")
    chunk_sz     = _cfgi("general","chunk_size",1048576)

    all_results  = {}   # pid → {"ips":set, "urls":set, …}
    total_scanned = 0
    unread = 0

    for target_pid in procs:
        maps = get_process_maps(target_pid)
        if maps is None:
            unread += 1
            continue
        readable = private_regions(maps)

        found = {"ips": set(), "urls": set(), "hosts": set(),
                 "emails": set(), "crypto": set()}

        try:
            with open(f"/proc/{target_pid}/mem", "rb", buffering=0) as mem:
                for r in readable:
                    for cat, _at, raw in search(region_pieces(mem, r, chunk_sz), _RE_NET):
                        text = raw.decode("ascii", "replace")
                        if cat == "ips" and skip_private and _is_private_ip(text) or cat == "crypto" and not is_crypto_address(text):
                            continue
                        found[cat].add(text)
                    total_scanned += r["size"]
        except OSError as e:
            logger.warning("NET_ARTEFACT pid=%s err=%s", target_pid, e)
            unread += 1
            continue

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
                if len(items) > 50:
                    _note(f"… {len(items) - 50} more (see report)")

    print()
    print(SEP)
    _info(f"Scanned {_human_bytes(total_scanned)} across {len(procs) - unread} process(es).")
    if unread:
        _err(f"{unread} process(es) could not be read.")

    logger.info("NET_ARTEFACT_DONE pids=%s", list(all_results.keys()))
    if save_out:
        rows = [[p, _proc_name(p), cat, item] for p, res in all_results.items() for cat, items in res.items() for item in sorted(items)]
        save_reports("network_artefacts", "Network artefacts", {"processes": len(all_results), "not_readable": unread, "found": len(rows)},
                     ["PID", "Process", "Kind", "Value"], rows)
    pause()


# ═══════════════════════════════════════════════════════════════════════════

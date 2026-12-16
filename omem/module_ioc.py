from __future__ import annotations

import json
import re
from collections import defaultdict
from datetime import datetime

from .banner import show_banner
from .colours import C, SEP, c, pause
from .config import _cfgi
from .constants import REPORT_DIR, YARA_DIR
from .input_helpers import _ask, _ask_yn
from .logging_setup import logger
from .process_helpers import _proc_name, get_process_maps, show_processes
from .progress_bar import ProgressBar, _human_bytes
from .status_display import _err, _head, _info, _note, _ok, _warn

# ═══════════════════════════════════════════════════════════════════════════
#  MODULE 6 — IOC PATTERN SCANNER  (YARA-lite)
# ═══════════════════════════════════════════════════════════════════════════

BUILTIN_IOCS = {
    "Meterpreter shellcode": [
        rb"\xfc\xe8\x89\x00\x00\x00",           # x86 Meterpreter stub
        rb"\xfc\x48\x83\xe4\xf0\xe8",            # x64 Meterpreter stub
    ],
    "Mimikatz strings": [
        rb"sekurlsa",
        rb"lsadump",
        rb"wdigest",
        rb"kiwi_mem",
    ],
    "PowerShell encoded": [
        rb"JABjAGwAaQBlAG4AdAA",                 # Base64 '$client'
        rb"powershell.*-enc",
        rb"IEX\s*\(",
    ],
    "Reverse shell indicators": [
        rb"/bin/sh",
        rb"/bin/bash",
        rb"bash -i",
        rb"nc -e",
        rb"0\.0\.0\.0",
    ],
    "Ransomware markers": [
        rb"YOUR FILES HAVE BEEN ENCRYPTED",
        rb"bitcoin",
        rb"\.onion",
        rb"ransom",
    ],
    "Credential patterns": [
        rb"password\s*=\s*",
        rb"passwd\s*:",
        rb"Authorization: Basic",
        rb"Bearer [A-Za-z0-9\-._~+/]{20,}",
    ],
    "Suspicious ELF injection": [
        rb"\x7fELF",                              # ELF magic bytes
        rb"mprotect",
        rb"mmap",
    ],
}


def _load_custom_rules() -> dict:
    rules = {}
    for f in YARA_DIR.glob("*.json"):
        try:
            data = json.loads(f.read_text())
            rules[data.get("name", f.stem)] = [
                p.encode() if isinstance(p, str) else p
                for p in data.get("patterns", [])
            ]
        except Exception as e:
            logger.warning("RULE_LOAD_FAIL file=%s err=%s", f, e)
    return rules


def module_ioc_scan():
    show_banner()
    _head("IOC PATTERN SCANNER  (YARA-lite)")
    _info("Scans process memory for known-malicious byte patterns and strings.")
    print()

    custom = _load_custom_rules()
    ioc_db = {**BUILTIN_IOCS, **custom}

    print(c(f"  Loaded {len(ioc_db)} IOC rule sets "
            f"({len(BUILTIN_IOCS)} built-in, {len(custom)} custom).", C.WHITE))
    print()

    show_processes()
    pid = _ask("Target PID")
    if not pid.isdigit():
        _err("Invalid PID."); pause(); return

    maps = get_process_maps(pid)
    if maps is None:
        _err("Cannot access process memory."); pause(); return

    name     = _proc_name(pid)
    readable = [r for r in maps if "r" in r["perm"] and "vsyscall" not in r["path"]]
    total_sz = sum(r["size"] for r in readable)
    chunk_sz = _cfgi("general","chunk_size",1048576)
    save_out = _ask_yn("Export matches to JSON? (y/n)", "y")

    _info(f"Scanning PID {pid} ({name}) — {_human_bytes(total_sz)}…")
    logger.info("IOC_SCAN_START pid=%s name=%s bytes=%d", pid, name, total_sz)

    hits     = defaultdict(list)   # rule_name → [(offset, preview)]
    pbar     = ProgressBar(total_sz, "Scanning")

    try:
        with open(f"/proc/{pid}/mem", "rb") as mem:
            for r in readable:
                mem.seek(r["start"])
                pos = r["start"]
                while pos < r["end"]:
                    data = mem.read(min(chunk_sz, r["end"] - pos))
                    if not data: break

                    for rule_name, patterns in ioc_db.items():
                        for pat in patterns:
                            try:
                                compiled = re.compile(pat, re.IGNORECASE)
                            except re.error:
                                compiled = re.compile(re.escape(pat), re.IGNORECASE)
                            for m in compiled.finditer(data):
                                offset = hex(pos + m.start())
                                preview = data[m.start():m.start()+64].decode(errors="replace")
                                hits[rule_name].append((offset, preview))

                    pos += len(data)
                    pbar.update(len(data))
        pbar.finish()

    except PermissionError:
        _err("Permission denied."); pause(); return
    except Exception as e:
        _err(f"Scan error: {e}"); pause(); return

    print()
    print(SEP)
    if not hits:
        _ok("No IOC matches found.")
    else:
        _warn(f"{sum(len(v) for v in hits.values())} match(es) across "
              f"{len(hits)} rule(s) — review carefully.")
        print()
        for rule, matches in hits.items():
            print(c(f"  ┌─ {rule}  ({len(matches)} match(es))", C.RED + C.BOLD))
            for off, prev in matches[:5]:
                print(f"    {c(off, C.DIM)} {c(prev[:80], C.YELLOW)}")
            if len(matches) > 5:
                _note(f"    … {len(matches)-5} more (see report).")
            print()
    print(SEP)

    if save_out:
        ts  = datetime.now().strftime("%Y%m%d_%H%M%S")
        out = REPORT_DIR / f"ioc_scan_{pid}_{ts}.json"
        serial = {k: [{"offset": o, "preview": p} for o, p in v]
                  for k, v in hits.items()}
        out.write_text(json.dumps({
            "pid": pid, "name": name, "time": ts,
            "total_matches": sum(len(v) for v in hits.values()),
            "hits": serial,
        }, indent=2), encoding="utf-8")
        _ok(f"Report saved → {out}")
        logger.info("IOC_SCAN_DONE pid=%s hits=%d path=%s",
                    pid, sum(len(v) for v in hits.values()), out)
    pause()


# ═══════════════════════════════════════════════════════════════════════════

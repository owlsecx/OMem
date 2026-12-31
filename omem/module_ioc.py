from __future__ import annotations

import json
import re
from collections import defaultdict

from .banner import show_banner
from .colours import C, SEP, c, pause
from .config import _cfgi
from .constants import YARA_DIR
from .input_helpers import _ask, _ask_yn
from .logging_setup import logger
from .memscan import private_regions, region_pieces, search
from .process_helpers import _proc_name, get_process_maps, show_processes
from .progress_bar import ProgressBar, _human_bytes
from .report_files import save_reports
from .status_display import _err, _head, _info, _note, _ok, _plain, _warn

# ═══════════════════════════════════════════════════════════════════════════
#  MODULE 6 — IOC PATTERN SCANNER  (YARA-lite)
# ═══════════════════════════════════════════════════════════════════════════

# ALERT: hardly ever in the memory of a harmless program; NOTE: worth a look
BUILTIN_IOCS = {
    "Meterpreter shellcode": ("ALERT", [
        rb"\xfc\xe8[\x82\x89\x8f]\x00\x00\x00\x60",      # x86 Meterpreter stub
        rb"\xfc\x48\x83\xe4\xf0\xe8",                  # x64 Meterpreter stub
    ]),
    "Mimikatz strings": ("ALERT", [
        rb"sekurlsa::", rb"lsadump::", rb"kerberos::golden", rb"kiwi_msv1_0", rb"gentilkiwi",
    ]),
    "PowerShell encoded": ("ALERT", [
        rb"JABjAGwAaQBlAG4AdAA",                     # Base64 '$client'
        rb"powershell(?:\.exe)?[^\x00\r\n]{0,200}\s-e(?:nc|ncodedcommand|c)?\s+[A-Za-z0-9+/=]{40}",
    ]),
    "Reverse shell": ("ALERT", [
        rb"(?:ba|z|k)?sh\s+-i\s*(?:>&|[0-9]?>|<)\s*[^\x00\r\n]{0,40}/dev/(?:tcp|udp)/[\w.:-]+/\d+",
        rb"(?<![\w-])(?:nc|ncat|netcat)\s+(?:[^\x00\r\n]{0,80}\s)?-e\s*/bin/(?:ba)?sh",
        rb"socket\.socket\([^\x00\r\n]{0,300}os\.dup2\(",
    ]),
    "Ransomware markers": ("ALERT", [
        rb"your (?:personal )?files (?:have been|are|were) encrypted",
        rb"to decrypt your files[^\x00\r\n]{0,200}(?:bitcoin|btc|monero|payment|\.onion)",
    ]),
    "Onion addresses": ("NOTE", [rb"(?<![a-z2-7])[a-z2-7]{56}\.onion"]),
    "Credential patterns": ("NOTE", [
        rb"(?<![\w])(?:password|passwd)\s*[=:]\s*[^\s\x00%{}<>$'\"]{6,64}(?=[\s\x00&;'\"])",
        rb"Authorization: (?:Basic|Bearer) [A-Za-z0-9\-._~+/=]{16,}",
    ]),
}
_KEPT = 1000                                    # matches kept per rule


def _load_custom_rules() -> dict:
    """Rules of the user: {"name": …, "patterns": […], "level": "ALERT" or "NOTE"}"""
    rules = {}
    for f in sorted(YARA_DIR.glob("*.json")):
        try:
            data = json.loads(f.read_text(encoding="utf-8"))
            patterns = [p.encode() for p in data["patterns"] if isinstance(p, str) and p]
            if not patterns:
                raise ValueError("no patterns")
            rules[str(data.get("name", f.stem))] = ("NOTE" if str(data.get("level", "")).upper() == "NOTE" else "ALERT", patterns)
        except (OSError, ValueError, KeyError, TypeError, AttributeError) as e:
            _warn(f"Rule file {f.name} is not used: {e!r}")
            logger.warning("RULE_LOAD_FAIL file=%s err=%r", f, e)
    return rules


def compile_rules(db: dict) -> dict:
    """{(rule, number): compiled pattern}; what is no regular expression is taken literally."""
    out = {}
    for rule, (_level, patterns) in db.items():
        for i, p in enumerate(patterns):
            try:
                out[rule, i] = re.compile(p, re.IGNORECASE)
            except re.error:
                out[rule, i] = re.compile(re.escape(p), re.IGNORECASE)
    return out


class IocHits:
    """Matches per rule: all are counted, the first ones kept."""

    def __init__(self, db: dict):
        self.level = {rule: level for rule, (level, _p) in db.items()}
        self.count: dict = defaultdict(int)
        self.rows: list = []                    # [level, rule, address, text, region]

    def add(self, rule: str, at: int, raw: bytes, region: str = "") -> None:
        self.count[rule] += 1
        if self.count[rule] <= _KEPT:
            self.rows.append([self.level.get(rule, "ALERT"), rule, hex(at), _plain(raw[:200].decode("utf-8", "replace")), region])

    def total(self, level: str) -> int:
        return sum(n for rule, n in self.count.items() if self.level.get(rule, "ALERT") == level)

    def show(self) -> None:
        if not self.count:
            _ok("No IOC matches found.")
            return
        alerts, notes = self.total("ALERT"), self.total("NOTE")
        (_warn if alerts else _info)(f"{alerts} alert(s) and {notes} note(s) across {len(self.count)} rule(s) — review carefully.")
        print()
        for rule in sorted(self.count, key=lambda x: self.level.get(x, "ALERT")):
            alert = self.level.get(rule, "ALERT") == "ALERT"
            print(c(f"  ┌─ {'ALERT' if alert else 'NOTE'}  {rule}  ({self.count[rule]} match(es))", (C.RED if alert else C.YELLOW) + C.BOLD))
            mine = [r for r in self.rows if r[1] == rule]
            for row in mine[:5]:
                print(f"    {c(row[2], C.DIM)} {c(row[3][:80], C.YELLOW)}")
            if self.count[rule] > 5:
                _note(f"    … {self.count[rule] - 5} more (see report).")
            print()

    def facts(self) -> dict:
        return {"alerts": self.total("ALERT"), "notes": self.total("NOTE")}

    headers = ["Level", "Rule", "Offset", "Found", "Region"]


def module_ioc_scan():
    show_banner()
    _head("IOC PATTERN SCANNER  (YARA-lite)")
    _info("Searches the private memory of a process (not its mapped files) for known patterns.")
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
    readable = private_regions(maps)
    total_sz = sum(r["size"] for r in readable)
    chunk_sz = _cfgi("general", "chunk_size", 1048576)
    save_out = _ask_yn("Save the matches? (y/n)", "y")

    _info(f"Scanning PID {pid} ({_plain(name)}) — {_human_bytes(total_sz)}…")
    logger.info("IOC_SCAN_START pid=%s name=%s bytes=%d", pid, name, total_sz)

    hits  = IocHits(ioc_db)
    rules = compile_rules(ioc_db)
    pbar  = ProgressBar(total_sz, "Scanning")

    try:
        with open(f"/proc/{pid}/mem", "rb", buffering=0) as mem:
            for r in readable:
                if "x" in r["perm"]:            # a program in memory that no file belongs to
                    first = next(region_pieces(mem, {**r, "end": r["start"] + 4096}, 4096), (0, b"", True))
                    if first[1].startswith(b"\x7fELF") and r["path"] != "[vdso]":
                        hits.add("ELF image without a file", r["start"], first[1][:16], r["path"])
                for (rule, _i), at, raw in search(region_pieces(mem, r, chunk_sz), rules):
                    hits.add(rule, at, raw, r["path"])
                pbar.update(r["size"])
        pbar.finish()

    except OSError as e:
        _err(f"Cannot read the memory: {e.strerror or e}"); pause(); return

    print()
    print(SEP)
    hits.show()
    print(SEP)

    logger.info("IOC_SCAN_DONE pid=%s %s", pid, hits.facts())
    if save_out:
        save_reports(f"ioc_scan_{pid}", "IOC scan", {"pid": pid, "process": name, **hits.facts()}, hits.headers, hits.rows)
    pause()


# ═══════════════════════════════════════════════════════════════════════════

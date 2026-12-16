from __future__ import annotations

import sys
import time

from .banner import show_banner
from .colours import C, SEP, c, clear, pause
from .constants import DEV, SITE
from .help import show_help
from .input_helpers import _ask
from .logging_setup import logger
from .module_dump import module_dump
from .module_entropy import module_entropy
from .module_heap import module_heap_inspect
from .module_ioc import module_ioc_scan
from .module_network import module_network_artefacts
from .module_offline import module_offline_dump
from .module_process_map import module_process_map
from .module_reports import module_reports
from .module_string_miner import module_string_miner
from .process_helpers import show_processes
from .settings_editor import module_settings
from .status_display import _warn

# ═══════════════════════════════════════════════════════════════════════════
#  MAIN MENU
# ═══════════════════════════════════════════════════════════════════════════

MENU = [
    ("1", "Process List",        show_processes,            "browse running processes"),
    ("2", "Process Map",         module_process_map,        "virtual address space"),
    ("3", "String Miner",        module_string_miner,       "ASCII / UTF-16LE extraction"),
    ("4", "Memory Dump",         module_dump,               "forensic raw dump"),
    ("5", "Entropy Analyser",    module_entropy,            "detect packed / encrypted regions"),
    ("6", "Network Artefacts",   module_network_artefacts,  "IPs, URLs, hostnames"),
    ("7", "IOC Scanner",         module_ioc_scan,           "YARA-lite pattern matching"),
    ("8", "Heap / Stack",        module_heap_inspect,       "executable anonymous regions"),
    ("9", "Report Browser",      module_reports,            "view past reports & dumps"),
    ("A", "Offline Dump",        module_offline_dump,       "analyse saved .raw dumps (v1.1)"),
    ("S", "Settings",            module_settings,           "edit configuration"),
]


def main_menu():
    while True:
        show_banner()
        print(c("  ⚠  Requires root.  Authorised forensic use only.", C.ORANGE + C.BOLD))
        print()

        for key, name, _, desc in MENU:
            k_c = c(f"[{key}]", C.CYAN)
            n_c = c(name, C.WHITE + C.BOLD)
            d_c = c(f"— {desc}", C.DIM)
            print(f"  {k_c}  {n_c:<28} {d_c}")

        print()
        k_h = c("[H]", C.YELLOW)
        k_x = c("[X]", C.RED)
        print(f"  {k_h}  {c('Help', C.YELLOW)}"
              f"{'':24}"
              f"{k_x}  {c('Exit', C.RED)}")
        print()
        print(SEP)

        choice = input(c("[»] OMem > ", C.CYAN)).strip().upper()

        dispatch = {key: fn for key, _, fn, _ in MENU}
        dispatch["H"] = show_help

        if choice in dispatch:
            if choice == "1":
                show_banner()
                f_str = _ask("Filter (name/command, or blank for all)", "")
                show_processes(f_str)
                pause()
            else:
                dispatch[choice]()
        elif choice in ("X", "Q", "0"):
            clear()
            print(c(f"\n  [✔] OMem closed.  {DEV}  ·  {SITE}\n", C.CYAN))
            logger.info("SESSION_END")
            sys.exit(0)
        else:
            _warn("Invalid selection.")
            time.sleep(0.5)


# ═══════════════════════════════════════════════════════════════════════════

from __future__ import annotations

from .banner import show_banner
from .colours import C, SEP3, c, pause
from .config import CFG, LIMITS, _cfg
from .constants import CONFIG_FILE
from .input_helpers import _ask
from .logging_setup import logger
from .status_display import _err, _head, _ok

# ═══════════════════════════════════════════════════════════════════════════
#  SETTINGS EDITOR
# ═══════════════════════════════════════════════════════════════════════════

def module_settings():
    show_banner()
    _head("CONFIGURATION")

    keys = [
        ("general","min_string_len",       "Minimum string length"),
        ("general","chunk_size",            "Read chunk size (bytes)"),
        ("general","max_op_size_gb",        "Max operation size (GB)"),
        ("general","max_display_strings",   "Max displayed strings"),
        ("general","show_offsets",          "Show memory offsets (true/false)"),
        ("general","wide_strings",          "Mine UTF-16LE strings (true/false)"),
        ("general","dry_run",               "Default dry-run mode (true/false)"),
    ]
    print(c(f"  {'#':<5} {'KEY':<30} {'CURRENT VALUE':<20} DESCRIPTION", C.BOLD))
    print(SEP3)
    for i, (sec, key, desc) in enumerate(keys, 1):
        val = _cfg(sec, key)
        print(f"  {c(str(i), C.GREEN):<13} {c(key, C.WHITE):<38} "
              f"{c(val, C.CYAN):<28} {c(desc, C.DIM)}")
    print(SEP3)
    print()

    num = _ask("Edit item number (or Enter to cancel)", "")
    if not num or not num.isdigit():
        return
    idx = int(num) - 1
    if idx < 0 or idx >= len(keys):
        _err("Out of range."); pause(); return

    sec, key, desc = keys[idx]
    current = _cfg(sec, key)
    new_val  = _ask(f"New value for '{key}'", current)
    if key in LIMITS:
        low, high = LIMITS[key]
        if not new_val.isdigit() or not low <= int(new_val) <= high:
            _err(f"Must be a number from {low} to {high}."); pause(); return
    elif new_val.lower() not in ("true", "false"):
        _err("Must be true or false."); pause(); return
    CFG.set(sec, key, new_val)
    try:
        with open(CONFIG_FILE, "w", encoding="utf-8") as f:
            CFG.write(f)
    except OSError as e:
        _err(f"Not saved: {e}"); pause(); return
    _ok(f"'{key}' updated to '{new_val}'")
    logger.info("CONFIG_CHANGE key=%s old=%s new=%s", key, current, new_val)
    pause()


# ═══════════════════════════════════════════════════════════════════════════

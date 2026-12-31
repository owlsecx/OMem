from __future__ import annotations

from .colours import C, c
from .status_display import _warn

# ═══════════════════════════════════════════════════════════════════════════
#  INPUT HELPERS
# ═══════════════════════════════════════════════════════════════════════════

def _ask(prompt: str, default: str = "") -> str:
    suffix = c(f" [{default}]", C.DIM) if default else ""
    raw    = input(c(f"[»] {prompt}", C.CYAN) + suffix + c(": ", C.CYAN)).strip()
    return raw if raw else default

def _ask_int(prompt: str, default: int, lo: int = 0, hi: int = 999999) -> int:
    while True:
        raw = _ask(prompt, str(default))
        try:
            v = int(raw)
            if lo <= v <= hi:
                return v
            _warn(f"Must be {lo}–{hi}.")
        except ValueError:
            _warn("Please enter a valid integer.")

def _ask_yn(prompt: str, default: str = "n") -> bool:
    return _ask(prompt, default).lower() in ("y", "yes")


# ═══════════════════════════════════════════════════════════════════════════

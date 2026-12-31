from __future__ import annotations

import os
import sys

class C:
    RED     = "\033[91m"
    GREEN   = "\033[92m"
    YELLOW  = "\033[93m"
    CYAN    = "\033[96m"
    WHITE   = "\033[97m"
    BOLD    = "\033[1m"
    RESET   = "\033[0m"
    MAGENTA = "\033[95m"
    BLUE    = "\033[94m"
    DIM     = "\033[2m"
    ORANGE  = "\033[38;5;208m"
    LIME    = "\033[38;5;118m"
    TEAL    = "\033[38;5;43m"
    ITALIC  = "\033[3m"

_NO_COLOR = not sys.stdout.isatty() or bool(os.environ.get("NO_COLOR"))

def c(text: str, *codes: str) -> str:
    if _NO_COLOR:
        return str(text)
    return "".join(codes) + str(text) + C.RESET

def clear():
    if sys.stdout.isatty():
        print("\033[H\033[2J\033[3J", end="", flush=True)

def pause():
    input(c("\n  [↩] Press Enter to return…", C.YELLOW))

W    = 72
SEP  = c("─" * W, C.CYAN)
SEP2 = c("═" * W, C.YELLOW)
SEP3 = c("·" * W, C.DIM)

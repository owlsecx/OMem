from __future__ import annotations

from .colours import C, SEP, c, clear
from .constants import DEV, SITE, TOOL, VERSION

# ═══════════════════════════════════════════════════════════════════════════
#  BANNER
# ═══════════════════════════════════════════════════════════════════════════

def show_banner():
    clear()
    print(c(r"""
  ██████╗ ███╗   ███╗███████╗███╗   ███╗
 ██╔═══██╗████╗ ████║██╔════╝████╗ ████║
 ██║   ██║██╔████╔██║█████╗  ██╔████╔██║
 ██║   ██║██║╚██╔╝██║██╔══╝  ██║╚██╔╝██║
 ╚██████╔╝██║ ╚═╝ ██║███████╗██║ ╚═╝ ██║
  ╚═════╝ ╚═╝     ╚═╝╚══════╝╚═╝     ╚═╝""", C.CYAN))
    print(c(f"  {TOOL}", C.MAGENTA + C.BOLD) +
          c(f"  —  Volatile Memory Forensic Analyser  {VERSION}", C.WHITE))
    print(c(f"  {DEV}", C.CYAN) + c(f"  ·  {SITE}", C.CYAN))
    print(SEP)


# ═══════════════════════════════════════════════════════════════════════════

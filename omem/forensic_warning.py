from __future__ import annotations

from .colours import C, SEP2, c
from .constants import LOG_FILE
from .logging_setup import logger

# ═══════════════════════════════════════════════════════════════════════════
#  FORENSIC WARNING
# ═══════════════════════════════════════════════════════════════════════════

def forensic_warning():
    print()
    print(SEP2)
    print(c("  *** F O R E N S I C   W A R N I N G ***", C.RED + C.BOLD))
    print()
    for line in [
        "Volatile memory is EXTREMELY FRAGILE — data changes every millisecond.",
        "Any read operation may cause page faults or swap activity.",
        "Ensure sufficient RAM and disk space before proceeding.",
        "All actions are logged for chain-of-custody purposes.",
        f"Log file : {LOG_FILE}",
        "Use ONLY on systems you are authorised to examine.",
    ]:
        print(c(f"  {line}", C.YELLOW))
    print()
    input(c("  [↩] Press Enter to confirm you understand the risks…", C.WHITE))
    print(SEP2)
    logger.info("FORENSIC_WARNING acknowledged by operator")


# ═══════════════════════════════════════════════════════════════════════════

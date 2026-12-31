from __future__ import annotations

from .constants import VERSION
from .banner import show_banner
from .colours import C, c, pause

# ═══════════════════════════════════════════════════════════════════════════
#  HELP
# ═══════════════════════════════════════════════════════════════════════════

def show_help():
    show_banner()
    print(c(f"""
  ╔{'═'*68}╗
  ║{'OMem  '+VERSION+'  —  Help':^68}║
  ╠{'═'*68}╣
  ║{'':68}║
  ║  PURPOSE                                                           ║
  ║  OMem performs live volatile-memory forensics on running Linux     ║
  ║  processes using /proc/<pid>/mem.  Requires root.                  ║
  ║{'':68}║
  ║  MODULES                                                           ║
  ║  1  Process List        — browse running processes by PID/RSS      ║
  ║  2  Process Map         — dump virtual address space regions       ║
  ║  3  String Miner        — ASCII + UTF-16LE string extraction       ║
  ║  4  Memory Dump         — forensic raw dump with SHA-256/MD5       ║
  ║  5  Entropy Analyser    — flag high-entropy (packed/encrypted)     ║
  ║  6  Network Artefacts   — extract IPs, URLs, hostnames, emails     ║
  ║  7  IOC Scanner         — YARA-lite built-in + custom rules        ║
  ║  8  Heap/Stack Inspector — detect executable anonymous regions     ║
  ║  9  Report Browser      — view past JSON reports and dump meta     ║
  ║  A  Offline Dump        — analyse a saved .raw dump                ║
  ║  S  Settings            — edit configuration                       ║
  ║{'':68}║
  ║  CUSTOM IOC RULES                                                  ║
  ║  Drop JSON files in ~/.omem/yara_rules/ with format:              ║
  ║    {{ "name": "Rule", "patterns": ["pattern1"], "level": "NOTE" }}   ║
  ║{'':68}║
  ║  COMMAND LINE                                                      ║
  ║  --offline DUMP --mode strings|entropy|ioc  [--output FILE]        ║
  ║  --list-dumps    --version    --help                               ║
  ║{'':68}║
  ║  FILES                                                             ║
  ║  Config  →  ~/.omem/omem.ini                                       ║
  ║  Log     →  ~/.omem/omem_forensic.log                              ║
  ║  Dumps   →  ~/.omem/dumps/                                         ║
  ║  Reports →  ~/.omem/reports/                                       ║
  ║{'':68}║
  ║  CHAIN OF CUSTODY                                                  ║
  ║  Every action is timestamped in omem_forensic.log.                ║
  ║  Dump files include SHA-256, MD5, SHA-512 and metadata JSON.      ║
  ║{'':68}║
  ╚{'═'*68}╝
""", C.CYAN))
    pause()


# ═══════════════════════════════════════════════════════════════════════════

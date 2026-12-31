from __future__ import annotations

import os
import sys

from .cli import _cli_offline, build_cli
from .colours import C, c
from .constants import DEV, DUMP_DIR, HOME_PROBLEM, SITE, TOOL, VERSION
from .forensic_warning import forensic_warning
from .interrupt import single_interrupt
from .logging_setup import logger
from .menu import main_menu
from .progress_bar import _human_bytes


def main() -> None:
    parser = build_cli()
    args = parser.parse_args()
    if args.output and not args.offline:
        parser.error("--output belongs to --offline")

    if args.list_dumps:
        for d in sorted(DUMP_DIR.glob("*.raw"), reverse=True):
            print(f"{_human_bytes(d.stat().st_size):>10}  {d}")
        sys.exit(0)

    if args.offline:
        sys.exit(_cli_offline(args.offline, args.mode, args.output or ""))

    if os.geteuid() != 0:
        print(c(f"\n  [✘] {TOOL} requires root privileges.  Run: sudo OMem\n",
                C.RED + C.BOLD))
        sys.exit(1)

    if HOME_PROBLEM:
        print(c(f"\n  [✘] Dumps and reports cannot be stored: {HOME_PROBLEM}\n", C.RED + C.BOLD))
        sys.exit(1)
    logger.info("SESSION_START version=%s uid=%d", VERSION, os.geteuid())
    single_interrupt()
    try:
        forensic_warning()
        main_menu()
    except KeyboardInterrupt:
        print(c(f"\n\n  [!] OMem interrupted.  {DEV}  ·  {SITE}\n", C.YELLOW))
        logger.info("SESSION_INTERRUPTED")
        sys.exit(130)
    except EOFError:
        print(c(f"\n\n  [✔] OMem closed.  {DEV}  ·  {SITE}\n", C.CYAN))
        logger.info("SESSION_END")
        sys.exit(0)

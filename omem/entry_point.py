from __future__ import annotations

import os
import signal
import sys

from .cli import _handle_sigint, _cli_offline, build_cli
from .colours import C, c
from .constants import DUMP_DIR, TOOL, VERSION
from .forensic_warning import forensic_warning
from .logging_setup import logger
from .menu import main_menu
from .progress_bar import _human_bytes


def main() -> None:
    signal.signal(signal.SIGINT, _handle_sigint)
    args = build_cli().parse_args()

    if args.list_dumps:
        for d in sorted(DUMP_DIR.glob("*.raw"), reverse=True):
            print(f"{_human_bytes(d.stat().st_size):>10}  {d}")
        sys.exit(0)

    if args.offline:
        sys.exit(_cli_offline(args.offline, args.mode))

    if os.geteuid() != 0:
        print(c(f"\n  [✘] {TOOL} requires root privileges.  Run: sudo OMem\n",
                C.RED + C.BOLD))
        sys.exit(1)

    logger.info("SESSION_START version=%s uid=%d", VERSION, os.geteuid())
    forensic_warning()
    main_menu()

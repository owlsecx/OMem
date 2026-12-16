from __future__ import annotations

import sys
import threading
import time

from .colours import C, c

# ═══════════════════════════════════════════════════════════════════════════
#  PROGRESS BAR  (pure stdlib)
# ═══════════════════════════════════════════════════════════════════════════

class ProgressBar:
    def __init__(self, total: int, label: str = "Progress", width: int = 40):
        self.total   = total or 1
        self.label   = label
        self.width   = width
        self.current = 0
        self._start  = time.time()
        self._lock   = threading.Lock()

    def update(self, n: int = 1):
        with self._lock:
            self.current = min(self.current + n, self.total)
            self._render()

    def _render(self):
        pct   = self.current / self.total
        done  = int(self.width * pct)
        bar   = c("█" * done, C.CYAN) + c("░" * (self.width - done), C.DIM)
        rate  = self.current / max(time.time() - self._start, 0.001)
        eta   = (self.total - self.current) / max(rate, 1)
        size  = _human_bytes(self.current)
        total = _human_bytes(self.total)
        line  = (f"\r  {c(self.label, C.YELLOW)} [{bar}] "
                 f"{c(f'{pct*100:.1f}%', C.WHITE)} "
                 f"{c(f'{size}/{total}', C.DIM)} "
                 f"{c(f'ETA:{eta:.0f}s', C.DIM)}  ")
        sys.stdout.write(line)
        sys.stdout.flush()

    def finish(self):
        with self._lock:
            elapsed = time.time() - self._start
            sys.stdout.write(
                f"\r  {c(self.label, C.GREEN)} {c('[done]', C.GREEN)} "
                f"{c(_human_bytes(self.total), C.WHITE)} "
                f"{c(f'in {elapsed:.1f}s', C.DIM)}"
                + " " * 20 + "\n")
            sys.stdout.flush()


def _human_bytes(n: int) -> str:
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024:
            return f"{n:.1f}{unit}"
        n /= 1024
    return f"{n:.1f}PB"


# ═══════════════════════════════════════════════════════════════════════════

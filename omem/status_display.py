from __future__ import annotations

from .colours import C, c

_CONTROL = {c: "·" for c in (*range(32), *range(127, 160))}

def _plain(text) -> str:
    """Memory and process names may hold characters that change the terminal."""
    return str(text).translate(_CONTROL)

def _ok(msg):    print(f"  {c('[✔]', C.GREEN)}  {msg}")
def _warn(msg):  print(f"  {c('[!]', C.ORANGE)}  {msg}")
def _err(msg):   print(f"  {c('[✘]', C.RED)}  {msg}")
def _info(msg):  print(f"  {c('[*]', C.CYAN)}  {msg}")
def _note(msg):  print(f"  {c('[~]', C.DIM)}  {c(msg, C.DIM)}")
def _hit(label, value, col=C.WHITE):
    print(c(f"  {label:<26}", C.DIM) + c(str(value), col))
def _head(title):
    print()
    print(c(f"  ┌─ {title}", C.YELLOW + C.BOLD))
    print()

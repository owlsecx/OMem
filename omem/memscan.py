from __future__ import annotations

import re
from pathlib import Path
from typing import Dict, Iterator, List, Tuple

# ═══════════════════════════════════════════════════════════════
#  READING AND SEARCHING
# ═══════════════════════════════════════════════════════════════

# Memory is read in pieces. A string or a pattern that lies across the border
# of two pieces must still be found, once and whole.
Piece = Tuple[int, bytes, bool]                 # (address, data, last piece of the region)
_KEEP = 65536                                   # carried over to the next piece
_EDGE = 1024                                    # a match so near to the end waits for the next piece


def file_pieces(path: Path, step: int) -> Iterator[Piece]:
    with open(path, "rb") as fh:
        at, data = 0, fh.read(step)
        while data:
            following = fh.read(step)
            yield at, data, not following
            at += len(data)
            data = following


def region_pieces(mem, region: dict, step: int) -> Iterator[Piece]:
    """Pieces of one mapping; pages that cannot be read are left out."""
    at, end = region["start"], region["end"]
    while at < end:
        want = min(step, end - at)
        try:
            mem.seek(at)
            data = mem.read(want)
        except (OSError, OverflowError, ValueError):
            data = b""
        if data:
            at += len(data)
            yield at - len(data), data, at >= end
        elif want > 4096:                       # find the readable pages in it one by one
            step = 4096
        else:
            at += want


def search(pieces: Iterator[Piece], patterns: Dict[str, "re.Pattern[bytes]"]) -> Iterator[Tuple[str, int, bytes]]:
    """(name of the pattern, address, found bytes)"""
    base, buf = 0, b""
    done: Dict[str, int] = {}
    for at, data, last in pieces:
        if not buf or at != base + len(buf):    # a gap: nothing continues
            base, buf, done = at, b"", {}
        buf += data
        for name, pattern in patterns.items():
            for m in pattern.finditer(buf, max(0, done.get(name, 0) - base)):
                if not last and (m.end() == len(buf) or m.start() > len(buf) - _EDGE):
                    break
                done[name] = base + m.end()
                if m.end() > m.start():
                    yield name, base + m.start(), m.group()
        if last:
            buf = b""
        else:
            cut = max(0, len(buf) - _KEEP)
            base, buf = base + cut, buf[cut:]


def string_patterns(min_len: int, wide: bool) -> Dict[str, "re.Pattern[bytes]"]:
    n = str(min_len).encode()
    found = {"ascii": re.compile(rb"[\x20-\x7e]{" + n + rb",}")}
    if wide:
        found["wide"] = re.compile(rb"(?:[\x20-\x7e]\x00){" + n + rb",}")
    return found


def text_of(kind: str, raw: bytes) -> str:
    return raw.decode("utf-16-le" if kind == "wide" else "ascii", errors="replace")


def readable_regions(maps: List[dict]) -> List[dict]:
    """What a program can read; [vvar] and [vsyscall] belong to the kernel."""
    return [r for r in maps if "r" in r["perm"] and not r["path"].startswith(("[vsyscall", "[vvar"))]


def private_regions(maps: List[dict]) -> List[dict]:
    """Without mapped files: their content is on the disk, and every library
    holds words such as /bin/sh."""
    return [r for r in readable_regions(maps) if not r["path"].startswith("/") or r["path"].startswith(("/memfd:", "/dev/shm/"))]

from __future__ import annotations

import hashlib
from pathlib import Path

# ═══════════════════════════════════════════════════════════════════════════
#  HASH HELPERS
# ═══════════════════════════════════════════════════════════════════════════

def _hash_file(path: Path) -> dict:
    md5    = hashlib.md5()
    sha256 = hashlib.sha256()
    sha512 = hashlib.sha512()
    with open(path, "rb") as f:
        while chunk := f.read(4 * 1024 * 1024):
            md5.update(chunk)
            sha256.update(chunk)
            sha512.update(chunk)
    return {
        "md5":    md5.hexdigest(),
        "sha256": sha256.hexdigest(),
        "sha512": sha512.hexdigest(),
    }


# ═══════════════════════════════════════════════════════════════════════════

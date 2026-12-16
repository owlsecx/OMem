from __future__ import annotations

import configparser

from .constants import CONFIG_FILE, DUMP_DIR, REPORT_DIR

# ═══════════════════════════════════════════════════════════════════════════
#  CONFIGURATION
# ═══════════════════════════════════════════════════════════════════════════

DEFAULTS = {
    "general": {
        "min_string_len":       "6",
        "chunk_size":           "1048576",
        "max_op_size_gb":       "8",
        "max_display_strings":  "500",
        "show_offsets":         "true",
        "wide_strings":         "true",
        "color_output":         "true",
        "dry_run":              "false",
    },
    "paths": {
        "dump_dir":    str(DUMP_DIR),
        "report_dir":  str(REPORT_DIR),
    },
    "ioc": {
        "suspicious_exts":  ".exe,.dll,.vbs,.ps1,.bat,.sh,.py,.elf",
        "suspicious_paths": "/tmp,/dev/shm,/var/tmp,C:\\Temp,C:\\Windows\\Temp",
    },
}

def _load_config() -> configparser.ConfigParser:
    cfg = configparser.ConfigParser()
    cfg.read_dict(DEFAULTS)
    if CONFIG_FILE.exists():
        cfg.read(CONFIG_FILE, encoding="utf-8")
    else:
        with open(CONFIG_FILE, "w") as f:
            cfg.write(f)
    return cfg

CFG = _load_config()

def _cfg(section: str, key: str, fallback=None):
    return CFG.get(section, key, fallback=str(fallback) if fallback is not None else "")

def _cfgb(section: str, key: str, fallback=True) -> bool:
    return CFG.getboolean(section, key, fallback=fallback)

def _cfgi(section: str, key: str, fallback=0) -> int:
    return CFG.getint(section, key, fallback=fallback)


# ═══════════════════════════════════════════════════════════════════════════

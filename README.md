<h1 align="center">🦉 OMem</h1>

<p align="center"><b>Volatile Memory Forensic Analyser</b><br/>
RAM dump · process maps · string mining · pattern search · entropy · heap · network artefacts · IOC / YARA-lite</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Category-OForensics-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Python-3.8%2B-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000" alt="OwlSec Toolkit"/>
  <img src="https://img.shields.io/badge/Version-2.0.0-0a0a0a?style=flat-square&labelColor=b30000"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OMem/releases/tag/v2.0.0"><b>⬇️ Download v2.0.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY.** Capture and analyse memory only on systems you own
> or are explicitly authorized to investigate. Live capture **requires root**.
> OMem keeps a chain-of-custody log of every action.

## 📌 Overview

> 🔓 Fully open source (GNU GPL-3.0) · pure Python standard library · no runtime dependencies.

OMem is a **live-memory forensics** toolkit for Debian-based Linux. It captures a
**RAM dump**, views **process maps**, mines **strings** (ASCII + UTF-16), runs
**pattern search**, **entropy** analysis, a **heap / stack inspector**,
**network-artefact** extraction, and an **IOC / YARA-lite** scanner, with
SHA-256 / MD5 integrity hashing, JSON / CSV / TXT reports, a **chain-of-custody**
log, config persistence and a dry-run mode. A non-interactive mode analyses a
saved **offline `.raw` dump** (strings / entropy / IOC) and may run without root.

## 💭 Why I built this

When a box is compromised, the answers are in RAM — and they evaporate the
moment you pull the plug. Heavyweight frameworks are overkill for a quick triage
on a Debian host, and they rarely keep a clean chain-of-custody. I wanted one
stdlib-only tool that dumps and mines live memory, hashes everything it touches,
scans for IOCs, and logs every step for the report — with an offline mode so I
can re-run the analysis on the captured dump later.

## ✨ Features

- **Process map viewer** — inspect `/proc/<pid>/maps`
- **String miner** — ASCII + UTF-16 extraction with length control
- **Memory dump** — capture a process or region to a hashed `.raw`
- **Entropy analyser** — flag encrypted / packed / compressed windows
- **Network artefacts** — IPv4, URLs, hostnames, emails, crypto addresses
- **IOC scanner** — built-in IOCs + custom YARA-lite rules, alerts and notes apart, private memory only
- **Heap / stack inspector**
- **Integrity** — SHA-256 / MD5 hashing of dumps and reports
- **Offline mode** — analyse a saved `.raw` dump (`--offline`, may run without root)
- **Reports** — JSON / CSV / TXT and self-contained HTML pages, chain-of-custody log, config persistence, dry-run
- Interactive menu TUI + non-interactive CLI (`--offline`, `--list-dumps`)

## ⚙️ Requirements

- **OS:** Linux (Debian / Owl OS / Ubuntu / Kali / Arch)
- **Python:** 3.8+
- **Dependencies:** Python standard library only (no external pip packages required)

## 📥 Install

```bash
git clone https://github.com/owlsecx/OMem.git
cd OMem
pip install .          # installs the `OMem` command
# or: python3 -m omem
```

## 🚀 Usage

```bash
sudo OMem                                   # interactive menu (root for live capture)
OMem --list-dumps                           # list dumps under ~/.omem/dumps
OMem --offline dump.raw --mode strings      # offline string mining (no root)
OMem --offline dump.raw --mode entropy      # offline entropy windows
OMem --offline dump.raw --mode ioc          # offline IOC scan (exit 3 on alerts)
OMem --offline dump.raw --output strings.html    # all results as one page (.json .csv .txt)
```

## 🗂️ Project layout

A Python package (`omem/`): `colours`, `constants`, `logging_setup`,
`status_display`, `config`, `progress_bar`, `banner`, `input_helpers`,
`forensic_warning`, `process_helpers`, `hash_helpers`,
`memscan`, `report_files`, `htmlkit`, `interrupt`, the module files
(`module_process_map`, `module_string_miner`, `module_dump`, `module_entropy`,
`module_network`, `module_ioc`, `module_heap`, `module_offline`,
`module_reports`), `settings_editor`, `help`, `menu`, `cli` and `entry_point`.

---

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/OMem/issues). Pull requests are welcome.

---

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC

Released under the [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).

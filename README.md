<h1 align="center">🦉 OLuksX</h1>

<p align="center"><b>Linux Disk-Encryption Configuration Auditor</b><br/>
LUKS1/LUKS2 header · luksDump · crypttab / fstab · clevis / TPM2 / FIDO2 · cipher & KDF & keyslots</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000" alt="Platform Linux"/>
  <img src="https://img.shields.io/badge/Category-OCipher-0a0a0a?style=flat-square&labelColor=b30000" alt="Category OCipher"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000" alt="License GPL-3.0-only"/>
  <img src="https://img.shields.io/badge/Python-3.8%2B-0a0a0a?style=flat-square&labelColor=b30000" alt="Python 3.8+"/>
  <img src="https://img.shields.io/badge/Deps-stdlib%20only-0a0a0a?style=flat-square&labelColor=b30000" alt="Deps stdlib only"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000" alt="OwlSec Toolkit"/>
  <img src="https://img.shields.io/badge/Version-2.0.0-0a0a0a?style=flat-square&labelColor=b30000" alt="Version 2.0.0"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OLuksX/releases/tag/v2.0.0"><b>⬇️ Download v2.0.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY** — Audit only systems and images you own or are explicitly permitted to assess. Unauthorised use is illegal.

---

## 📌 Overview

> 🔓 **OLuksX is fully open source.** The complete source code is published in this
> repository under the GNU GPL-3.0. Nothing is hidden: read it, build it, audit it.

OLuksX audits Linux disk encryption from configuration and headers on disk,
strictly read-only. It parses LUKS1 and LUKS2 headers from the raw binary
(`struct`), reads the LUKS2 JSON metadata into a normalised volume model, parses
`cryptsetup luksDump` text, and reads clevis, `dmsetup`, `crypttab` and `fstab`.
It analyses the cipher, mode and IV, the KDF (PBKDF2 vs Argon2id and its cost),
key slots, TPM2 / FIDO2 / clevis bindings, keyfiles, header backups, initramfs
inclusion and plain dm-crypt use. Each finding maps to a CWE and a MITRE ATT&CK
technique, is scored into an A–F grade, and can be exported as TXT / Markdown /
JSON / CSV / SARIF, with hardened templates included.

---

## 💭 Why I built this

"The disk is encrypted" hides a lot: a LUKS1 volume still on PBKDF2, an Argon2
cost tuned too low, a cleartext keyfile shipped in the initramfs, a swap partition
left unencrypted, a TPM2 binding with no PIN, or plain dm-crypt with no integrity.
I wanted one offline tool that reads the actual headers and the crypttab — on a
live host or a mounted image — and tells me exactly how strong the encryption
really is, scored and reportable.

---

## ✨ Features

- **Raw LUKS1/LUKS2 header parser** (binary `struct`, read-only)
- **LUKS2 JSON metadata** → normalised volume model
- **`cryptsetup luksDump`** text parser (LUKS1 + LUKS2)
- **clevis / dmsetup / crypttab / fstab** parsers
- **Cipher analysis** — algorithm, mode, IV; flags CBC/ESSIV, XTS key size, plain
- **KDF analysis** — PBKDF2 vs Argon2i/id, iteration / memory cost
- **Key slots**, keyfiles, **TPM2 / FIDO2 / clevis** bindings
- **System audit** — crypttab / fstab, keyfiles, header backups, initramfs
- **Framework mapping** — CWE + MITRE ATT&CK, severity, A–F grade
- `--root`-aware discovery for mounted images / extracted trees
- **Exports** — TXT / Markdown / JSON / CSV / SARIF, `--fail-on` CI gate
- **Hardened templates**, and `--dump` / `--dump-json-metadata` inspectors
- **Self-test** (`--demo`) with synthetic LUKS1 / LUKS2 header images
- Interactive menu-driven TUI and a full non-interactive CLI

---

## ⚙️ Requirements

- **Linux**
- Prebuilt binary: no Python needed
- From source: Python 3.8+ (standard library only)

---

## 📥 Install / Download

**Prebuilt Linux x86-64 binary** — download `OLuksX` from the
[v2.0.0 release](https://github.com/owlsecx/OLuksX/releases/tag/v2.0.0):

```bash
chmod +x OLuksX
./OLuksX --help
```

**From source:**

```bash
git clone https://github.com/owlsecx/OLuksX.git
cd OLuksX
python3 -m oluksx --help        # run in place
pip install .                  # or install the `OLuksX` command
```

---

## 🚀 Usage

```bash
OLuksX                                     # interactive menu
OLuksX --demo                              # synthetic LUKS1/LUKS2 fixtures
OLuksX --header /dev/sda2                   # parse & audit a LUKS header
OLuksX --crypttab /etc/crypttab             # audit crypttab
OLuksX --root ./mnt --scan                  # audit a mounted image / tree
OLuksX --scan --format sarif -o out.sarif --fail-on high
OLuksX --dump image.luks | --dump-json-metadata image.luks
OLuksX --explain OLX-001 | --list-rules | --template | --version
```

`--help` lists every option.

---

## 🗂️ Project layout

A Python package (`oluksx/`):

```
LICENSE
README.md
pyproject.toml
.gitignore
OLuksX.desktop
oluksx/
oluksx/__init__.py
oluksx/__main__.py
oluksx/audit_scoring.py
oluksx/banner.py
oluksx/cipher_analysis.py
oluksx/clevis_crypttab_parsers.py
oluksx/cli_non_interactive_mode.py
oluksx/colour_design_system.py
oluksx/config.py
oluksx/context.py
oluksx/demo_selftest.py
oluksx/discovery.py
oluksx/entry_point.py
oluksx/exports.py
oluksx/finding_model.py
oluksx/hardened_templates.py
oluksx/identity_constants.py
oluksx/input_classification.py
oluksx/interactive_modules.py
oluksx/luks_parser.py
oluksx/luks_volume_audit.py
oluksx/luksdump_parser.py
oluksx/main_menu.py
oluksx/masking_helpers.py
oluksx/orchestration.py
oluksx/per_input_auditors.py
oluksx/rendering.py
oluksx/rule_catalogue.py
oluksx/save_clipboard.py
oluksx/system_audit.py
oluksx/ui_primitives.py
```

---

## 🔍 Transparency

OLuksX is fully open source: the complete code is in this repository, so you can read
exactly what it does. **No telemetry, no analytics, no licence check-in.** It uses only the Python standard library.
Verify it yourself — read the source.

Release signing, GPL compliance and vulnerability reporting:
[**TRUST.md**](https://github.com/owlsecx/owl-os/blob/main/TRUST.md)

---

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/OLuksX/issues). Pull requests are welcome.

---

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC

Released under the [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).

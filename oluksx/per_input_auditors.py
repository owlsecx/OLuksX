from __future__ import annotations

import json
import re
import stat
from pathlib import Path
from typing import Any, Dict, List, Optional

from .cipher_analysis import analyze_cipher
from .clevis_crypttab_parsers import parse_clevis_list, parse_crypttab, parse_dmsetup, parse_fstab
from .config import CONFIG
from .context import safe_stat
from .input_classification import KINDS
from .luks_parser import luks2_json_to_volume, read_raw_header
from .luks_volume_audit import audit_clevis_cfg, audit_volume, volume_summary
from .luksdump_parser import _KEYDUMP_RE, parse_luksdump_luks1, parse_luksdump_luks2
from .masking_helpers import _mode_str
from .rule_catalogue import finding
from .system_audit import SystemModel, _pok, _read_text

# ═══════════════════════════════════════════════════════════════
# PER-INPUT AUDITORS
# ═══════════════════════════════════════════════════════════════


def _perm_check_export(p: Path, label: str, rule: str) -> List[Dict[str, Any]]:
    if not CONFIG.get("check_perms", True) or not _pok(p, "is_file"): return []
    st = safe_stat(p)
    if st is not None and st.st_mode & (stat.S_IRGRP | stat.S_IROTH):
        return [finding(rule, label + " mode " + _mode_str(st.st_mode), label)]
    return []

def _new_report(target: str, kind: str) -> Dict[str, Any]:
    return {"target": target, "kind": kind, "role": KINDS.get(kind, kind), "summary": {},
            "findings": [], "score": {}}

def audit_header_file(p: Path, label: str, sm: SystemModel) -> Dict[str, Any]:
    rep = _new_report(label, "header")
    vol, ff = read_raw_header(p)
    rep["findings"].extend(ff)
    if vol is not None:
        vol["source"] = label
        sm.volumes.append(vol)
        rep["summary"] = volume_summary(vol)
        rep["role"] = rep["summary"]["role"]
        rep["findings"].extend(audit_volume(vol, label))
        if _pok(p, "is_file") and not str(p).startswith("/dev/"):
            rep["findings"].extend(_perm_check_export(p, label, "OLX-131"))
    return rep

def audit_dump_text(text: str, label: str, sm: SystemModel, p: Optional[Path] = None) -> Dict[str, Any]:
    rep = _new_report(label, "dump")
    exposed = bool(_KEYDUMP_RE.search(text))
    m = re.search(r"^Version:\s*(\d+)", text, re.M)
    ver = m.group(1) if m else ("2" if "Keyslots:" in text else "1")
    if ver == "1": vol = parse_luksdump_luks1(text, label)
    elif ver == "2": vol = parse_luksdump_luks2(text, label)
    else:
        rep["findings"].append(finding("OLX-005", "Version: " + ver, label))
        return rep
    vol["origin"] = "luksDump"
    vol["key_exposed"] = exposed
    sm.volumes.append(vol)
    rep["summary"] = volume_summary(vol)
    rep["role"] = rep["summary"]["role"]
    rep["findings"].extend(audit_volume(vol, label))
    if p is not None: rep["findings"].extend(_perm_check_export(p, label, "OLX-141"))
    return rep

def audit_json_text(text: str, label: str, sm: SystemModel, p: Optional[Path] = None) -> Dict[str, Any]:
    rep = _new_report(label, "json")
    try:
        meta = json.loads(text)
    except ValueError as e:
        rep["findings"].append(finding("OLX-150", "invalid JSON: " + str(e)[:80], label))
        return rep
    if not isinstance(meta, dict) or "keyslots" not in meta:
        rep["findings"].append(finding("OLX-150", "JSON lacks LUKS2 keyslots/segments", label))
        return rep
    vol = luks2_json_to_volume(meta, label)
    sm.volumes.append(vol)
    rep["summary"] = volume_summary(vol)
    rep["role"] = rep["summary"]["role"]
    rep["findings"].extend(audit_volume(vol, label))
    if p is not None: rep["findings"].extend(_perm_check_export(p, label, "OLX-141"))
    return rep

def audit_clevis_text(text: str, label: str, sm: SystemModel) -> Dict[str, Any]:
    rep = _new_report(label, "clevis")
    binds = parse_clevis_list(text)
    sm.clevis.extend(binds)
    if not binds: rep["findings"].append(finding("OLX-150", "no `N: pin '{json}'` lines", label))
    for b in binds: rep["findings"].extend(audit_clevis_cfg(b, label, "slot " + b["slot"], b["line"]))
    rep["summary"] = {"role": "Clevis bindings", "bindings": ", ".join(b["slot"] + ":" + b["pin"] for b in binds) or "-"}
    return rep

def audit_dmsetup_text(text: str, label: str, sm: SystemModel) -> Dict[str, Any]:
    rep = _new_report(label, "dmsetup")
    rows = parse_dmsetup(text)
    if not rows: rep["findings"].append(finding("OLX-150", "no crypt targets", label))
    for r in rows:
        tag = "dm " + r["name"]
        if r["exposed"]:
            rep["findings"].append(finding("OLX-140", tag + ": hex volume key in table (" + str(r["key_bits"]) +
                                           "-bit, REDACTED)", label, r["line"]))
        rep["findings"].extend(analyze_cipher(r["cipher"], r["key_bits"], label, tag, r["line"]))
        opts = " ".join(r["opts"])
        if "allow_discards" in opts:
            rep["findings"].append(finding("OLX-091", tag + ": allow_discards", label, r["line"]))
        if "integrity:" in opts: rep["findings"].append(finding("OLX-134", tag + ": " + opts, label, r["line"]))
        else: rep["findings"].append(finding("OLX-132", tag + ": no integrity option", label, r["line"]))
        if any(x in opts for x in ("no_read_workqueue", "no_write_workqueue", "same_cpu_crypt")):
            rep["findings"].append(finding("OLX-137", tag + ": " + opts, label, r["line"]))
    rep["summary"] = {"role": "dm-crypt table", "targets": ", ".join(r["name"] + ":" + r["cipher"] for r in rows) or "-"}
    return rep

def load_system_file(p: Path, kind: str, label: str, sm: SystemModel) -> List[Dict[str, Any]]:
    text = _read_text(p)
    if kind == "crypttab":
        ents, bad = parse_crypttab(text)
        sm.crypttab.extend(ents)
        sm.crypttab_file = label
    else:
        ents, bad = parse_fstab(text)
        sm.fstab.extend(ents)
        sm.fstab_file = label
    return [finding("OLX-152", kind + " line has too few fields", label, b) for b in bad]

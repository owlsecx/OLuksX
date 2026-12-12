from __future__ import annotations

import json
import re
from typing import Any, Dict, List, Tuple

from .masking_helpers import _b64url_json, _int

# ═══════════════════════════════════════════════════════════════
# CLEVIS, DMSETUP, CRYPTTAB, FSTAB PARSERS
# ═══════════════════════════════════════════════════════════════


def decode_clevis_jwe(jwe: Any) -> Dict[str, Any]:
    """Return clevis pin config from a JWE *protected header* (metadata only)."""
    prot = ""
    if isinstance(jwe, dict): prot = str(jwe.get("protected", ""))
    elif isinstance(jwe, str): prot = jwe.split(".", 1)[0]
    hdr = _b64url_json(prot) if prot else None
    if not hdr: return {}
    cl = hdr.get("clevis") if isinstance(hdr.get("clevis"), dict) else {}
    return clevis_summarise(str(cl.get("pin", "")), cl.get(str(cl.get("pin", ""))) or {})

def clevis_summarise(pin: str, cfg: Any) -> Dict[str, Any]:
    out: Dict[str, Any] = {"pin": pin}
    if not isinstance(cfg, dict): return out
    if pin == "tang":
        out["url"] = str(cfg.get("url", ""))
        out["thp"] = bool(cfg.get("thp"))
        out["adv"] = bool(cfg.get("adv"))
    elif pin == "tpm2":
        out["pcr_ids"] = str(cfg.get("pcr_ids", "") or "")
        out["pcr_bank"] = str(cfg.get("pcr_bank", "") or "")
    elif pin == "sss":
        out["t"] = _int(cfg.get("t"), 1)
        subs: List[Dict[str, Any]] = []
        pins = cfg.get("pins")
        if isinstance(pins, dict):
            for p, lst in pins.items():
                for c in (lst if isinstance(lst, list) else [lst]): subs.append(clevis_summarise(str(p), c))
        for j in (cfg.get("jwe") or []):
            d = decode_clevis_jwe(j)
            if d: subs.append(d)
        out["pins"] = subs
    return out

def parse_clevis_list(text: str) -> List[Dict[str, Any]]:
    out = []
    for i, raw in enumerate(text.splitlines(), 1):
        m = re.match(r"^\s*(\d+):\s*(tang|tpm2|sss|pkcs11|yubikey)\s+'(.*)'\s*$", raw)
        if not m: continue
        try:
            cfg = json.loads(m.group(3))
        except ValueError:
            cfg = {}
        s = clevis_summarise(m.group(2), cfg)
        s["slot"] = m.group(1)
        s["line"] = i
        out.append(s)
    return out

def parse_dmsetup(text: str) -> List[Dict[str, Any]]:
    out = []
    for i, raw in enumerate(text.splitlines(), 1):
        m = re.match(r"^\s*(?:(\S+):\s+)?\d+\s+\d+\s+crypt\s+(\S+)\s+(\S+)\s+\d+\s+(\S+)\s+\d+(.*)$", raw)
        if not m: continue
        key = m.group(3)
        exposed = bool(re.fullmatch(r"[0-9a-fA-F]{32,}", key))
        bits = len(key) * 4 if exposed else (_int(key.split(":")[1]) or 0) * 8 if key.startswith(":") else 0
        opts = m.group(5).split()
        out.append({"name": m.group(1) or "dm-crypt", "cipher": m.group(2).lower(), "key_bits": bits,
                    "exposed": exposed, "device": m.group(4), "opts": opts, "line": i})
    return out

def parse_options(s: str) -> Dict[str, str]:
    d: Dict[str, str] = {}
    for part in [x.strip() for x in s.split(",") if x.strip()]:
        if "=" in part:
            k, v = part.split("=", 1)
            d[k.strip()] = v.strip()
        else: d[part] = ""
    return d

def parse_crypttab(text: str) -> Tuple[List[Dict[str, Any]], List[int]]:
    entries, bad = [], []
    for i, raw in enumerate(text.splitlines(), 1):
        s = raw.split("#", 1)[0].strip() if not raw.strip().startswith("#") else ""
        if not s: continue
        parts = s.split()
        if len(parts) < 2:
            bad.append(i)
            continue
        entries.append({"name": parts[0], "source": parts[1],
                        "key": parts[2] if len(parts) > 2 else "none",
                        "options": parse_options(parts[3]) if len(parts) > 3 else {},
                        "raw_opts": parts[3] if len(parts) > 3 else "", "line": i})
    return entries, bad

def parse_fstab(text: str) -> Tuple[List[Dict[str, Any]], List[int]]:
    entries, bad = [], []
    for i, raw in enumerate(text.splitlines(), 1):
        s = raw.strip()
        if not s or s.startswith("#"):
            continue
        parts = s.split()
        if len(parts) < 3:
            bad.append(i)
            continue
        entries.append({"source": parts[0], "mount": parts[1], "type": parts[2],
                        "options": parse_options(parts[3]) if len(parts) > 3 else {}, "line": i})
    return entries, bad

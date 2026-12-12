from __future__ import annotations

import re
from typing import Any, Dict, List, Optional

from .luks_parser import LUKS2_BIN_SIZE, luks1_to_volume, luks2_json_to_volume
from .masking_helpers import _int

# ═══════════════════════════════════════════════════════════════
# `cryptsetup luksDump` TEXT PARSER  (LUKS1 + LUKS2)
# ═══════════════════════════════════════════════════════════════


_KEYDUMP_RE = re.compile(r"^\s*(MK dump|Volume key|Master key)\s*:", re.I | re.M)

def _bits(v: str) -> int:
    return _int(v, 0) or 0

def parse_luksdump_luks1(text: str, source: str) -> Dict[str, Any]:
    kv: Dict[str, str] = {}
    slots: List[Dict[str, Any]] = []
    cur: Optional[Dict[str, Any]] = None
    for raw in text.splitlines():
        m = re.match(r"^Key Slot (\d+):\s*(ENABLED|DISABLED)", raw.strip())
        if m:
            cur = {"id": m.group(1), "state": "active" if m.group(2) == "ENABLED" else "inactive",
                   "iterations": None, "af_stripes": None}
            slots.append(cur)
            continue
        if ":" not in raw: continue
        k, v = raw.split(":", 1)
        k, v = k.strip(), v.strip()
        if cur is not None and raw[:1] in ("\t", " "):
            if k.lower() == "iterations": cur["iterations"] = _int(v)
            elif k.lower() == "af stripes": cur["af_stripes"] = _int(v)
        elif cur is None: kv[k.lower()] = v
    h = {"version": 1, "cipher_name": kv.get("cipher name", ""), "cipher_mode": kv.get("cipher mode", ""),
         "hash_spec": kv.get("hash spec", ""), "payload_offset": _int(kv.get("payload offset"), 0),
         "key_bytes": _bits(kv.get("mk bits", "0")) // 8, "mk_iterations": _int(kv.get("mk iterations")),
         "uuid": kv.get("uuid", ""), "slots": slots}
    return luks1_to_volume(h, source)

def parse_luksdump_luks2(text: str, source: str) -> Dict[str, Any]:
    meta: Dict[str, Any] = {"keyslots": {}, "segments": {}, "tokens": {}, "digests": {},
                            "config": {"flags": [], "requirements": {"mandatory": []}}}
    section_name = ""
    item: Optional[Dict[str, Any]] = None
    last_key = ""
    for raw in text.splitlines():
        if not raw.strip(): continue
        s = raw.strip()
        if not raw[:1].isspace():
            item = None
            low = s.lower().rstrip(":")
            if low in ("data segments", "keyslots", "tokens", "digests"):
                section_name = {"data segments": "segments"}.get(low, low)
                continue
            section_name = ""
            if ":" in s:
                k, v = s.split(":", 1)
                k, v = k.strip().lower(), v.strip()
                if k == "uuid": meta["_uuid"] = v
                elif k == "label":
                    meta["_label"] = "" if v.startswith("(no") else v
                elif k == "epoch": meta["_epoch"] = _int(v)
                elif k == "metadata area":
                    meta["config"]["json_size"] = str((_int(v, LUKS2_BIN_SIZE) or LUKS2_BIN_SIZE) - LUKS2_BIN_SIZE)
                elif k == "flags":
                    meta["config"]["flags"] = [x for x in re.split(r"[\s,]+", v) if x and not x.startswith("(no")]
                elif k == "requirements":
                    meta["config"]["requirements"]["mandatory"] = [x for x in re.split(r"[\s,]+", v)
                                                                   if x and not x.startswith("(no")]
            continue
        m = re.match(r"^\s{1,4}(\d+):\s*(\S+)", raw)
        if section_name and m and not raw.startswith("\t"):
            item = {"type": m.group(2)}
            meta[section_name][m.group(1)] = item
            last_key = ""
            continue
        if item is None or ":" not in s:
            if item is not None and last_key and section_name == "tokens":
                prev = item.get(last_key)
                item[last_key] = (str(prev) + " " + s).strip() if prev else s
            continue
        k, v = s.split(":", 1)
        k, v = k.strip(), v.strip()
        last_key = k
        kl = k.lower()
        if section_name == "segments":
            if kl == "cipher": item["encryption"] = v
            elif kl == "sector": item["sector_size"] = _int(v, 512)
            elif kl == "integrity": item["integrity"] = {"type": v}
            elif kl == "flags": item["flags"] = [x for x in re.split(r"[\s,]+", v) if x]
            else: item[kl] = v
        elif section_name == "keyslots":
            kdf = item.setdefault("kdf", {})
            area = item.setdefault("area", {})
            af = item.setdefault("af", {})
            if kl == "key": item["key_size"] = _bits(v) // 8
            elif kl == "priority": item["priority"] = v
            elif kl == "cipher": area["encryption"] = v
            elif kl == "cipher key": area["key_size"] = _bits(v) // 8
            elif kl == "pbkdf": kdf["type"] = v
            elif kl == "time cost": kdf["time"] = _int(v)
            elif kl == "memory": kdf["memory"] = _int(v)
            elif kl == "threads": kdf["cpus"] = _int(v)
            elif kl == "hash": kdf["hash"] = v
            elif kl == "iterations": kdf["iterations"] = _int(v)
            elif kl == "af stripes": af["stripes"] = _int(v)
            elif kl == "af hash": af["hash"] = v
            elif kl == "digest id": item["_digest"] = v
        elif section_name == "tokens":
            if kl == "keyslot": item.setdefault("keyslots", []).append(v)
            else: item[k] = v
        elif section_name == "digests":
            if kl == "hash": item["hash"] = v
            elif kl == "iterations": item["iterations"] = _int(v)
            elif kl == "keyslots" or kl == "keyslot": item.setdefault("keyslots", []).extend(re.split(r"[\s,]+", v))
    # map explicit "Digest ID" in keyslots onto digests
    for kid, k in meta["keyslots"].items():
        did = k.get("_digest")
        if did is not None and did in meta["digests"]:
            meta["digests"][did].setdefault("keyslots", [])
            if kid not in meta["digests"][did]["keyslots"]: meta["digests"][did]["keyslots"].append(kid)
    # tokens: normalise "true"/"false" strings & PCR lists
    for t in meta["tokens"].values():
        for k in list(t.keys()):
            v = t[k]
            if isinstance(v, str) and v.lower() in ("true", "false"): t[k] = v.lower() == "true"
    vol = luks2_json_to_volume(meta, source)
    vol["origin"] = "luksDump"
    return vol

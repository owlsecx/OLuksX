from __future__ import annotations

import hashlib
import json
import struct
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

from .config import CONFIG
from .masking_helpers import _cstr, _int
from .rule_catalogue import finding

# ═══════════════════════════════════════════════════════════════
# RAW LUKS HEADER PARSER + LUKS2 JSON METADATA MODEL (binary, read-only)
# ═══════════════════════════════════════════════════════════════


LUKS_MAGIC   = b"LUKS\xba\xbe"
LUKS2_MAGIC2 = b"SKUL\xba\xbe"
LUKS1_HDR_FMT = ">6sH32s32s32sII20s32sI40s"      # 208 bytes
LUKS1_KS_FMT  = ">II32sII"                       # 48 bytes × 8
LUKS1_KS_ACTIVE   = 0x00AC71F3
LUKS1_KS_INACTIVE = 0x0000DEAD
LUKS2_BIN_FMT = ">6sHQQ48s32s64s40s48sQ184s64s"  # 512 bytes (+ 3584 padding)
LUKS2_BIN_SIZE = 4096
_LUKS2_VALID_HDR_SIZES = {16384 << i for i in range(0, 9)}

def is_luks_image(p: Path) -> bool:
    try:
        with open(p, "rb") as f:
            return f.read(6) == LUKS_MAGIC
    except OSError:
        return False

def parse_luks1_binary(data: bytes) -> Dict[str, Any]:
    n = struct.calcsize(LUKS1_HDR_FMT)
    (magic, ver, cname, cmode, hspec, payload, keybytes, _mkd, _mks, mkiter,
     uuid) = struct.unpack(LUKS1_HDR_FMT, data[:n])
    slots = []
    for i in range(8):
        off = n + i * 48
        active, iters, _salt, kmoff, stripes = struct.unpack(LUKS1_KS_FMT, data[off:off + 48])
        state = ("active" if active == LUKS1_KS_ACTIVE else
                 "inactive" if active == LUKS1_KS_INACTIVE else "corrupt")
        slots.append({"id": str(i), "state": state, "iterations": iters, "af_stripes": stripes,
                      "km_offset": kmoff})
    return {"version": ver, "cipher_name": _cstr(cname), "cipher_mode": _cstr(cmode),
            "hash_spec": _cstr(hspec), "payload_offset": payload, "key_bytes": keybytes,
            "mk_iterations": mkiter, "uuid": _cstr(uuid), "slots": slots}

def luks1_to_volume(h: Dict[str, Any], source: str) -> Dict[str, Any]:
    ks = []
    for s in h["slots"]:
        if s["state"] != "active": continue
        ks.append({"id": s["id"], "type": "luks1", "key_bits": h["key_bytes"] * 8,
                   "priority": "normal", "kdf": "pbkdf2", "iterations": s["iterations"],
                   "memory": None, "time": None, "cpus": None, "hash": h["hash_spec"],
                   "area_cipher": h["cipher_name"] + "-" + h["cipher_mode"],
                   "area_key_bits": h["key_bytes"] * 8, "af_stripes": s["af_stripes"],
                   "af_hash": h["hash_spec"], "bound": True})
    corrupt = [s["id"] for s in h["slots"] if s["state"] == "corrupt"]
    return {
        "format": "luks1", "source": source, "uuid": h["uuid"], "label": "",
        "seqid": None, "metadata_size": None,
        "cipher": (h["cipher_name"] + "-" + h["cipher_mode"]).lower(),
        "key_bits": h["key_bytes"] * 8, "sector_size": 512, "hash": h["hash_spec"],
        "keyslots": ks, "tokens": [], "segments": [{"id": "0", "type": "crypt",
                                                     "encryption": (h["cipher_name"] + "-" + h["cipher_mode"]).lower(),
                                                     "sector_size": 512, "integrity": None, "flags": []}],
        "digests": [{"id": "0", "type": "pbkdf2", "hash": h["hash_spec"],
                     "iterations": h["mk_iterations"], "keyslots": [k["id"] for k in ks]}],
        "flags": [], "requirements": [], "checksum": None, "secondary": None,
        "corrupt_slots": corrupt, "key_exposed": False, "notes": [],
    }

def parse_luks2_binary(data: bytes, off: int = 0) -> Dict[str, Any]:
    (magic, ver, hdr_size, seqid, label, csum_alg, _salt, uuid, subsystem, hdr_off, _pad,
     csum) = struct.unpack(LUKS2_BIN_FMT, data[off:off + 512])
    return {"magic": magic, "version": ver, "hdr_size": hdr_size, "seqid": seqid,
            "label": _cstr(label), "csum_alg": _cstr(csum_alg), "uuid": _cstr(uuid),
            "subsystem": _cstr(subsystem), "hdr_offset": hdr_off, "csum": csum}

def luks2_checksum(data: bytes, off: int, hdr_size: int) -> bytes:
    blob = data[off:off + 448] + b"\x00" * 64 + data[off + 512:off + hdr_size]
    return hashlib.sha256(blob).digest()

def read_raw_header(p: Path) -> Tuple[Optional[Dict[str, Any]], List[Dict[str, Any]]]:
    """Read ONLY the LUKS metadata region (never keyslot areas / payload)."""
    label = str(p)
    ff: List[Dict[str, Any]] = []
    cap = max(1, int(CONFIG.get("max_header_mib", 16))) * 1024 * 1024
    with open(p, "rb") as f:
        first = f.read(LUKS2_BIN_SIZE)
        if len(first) < 6 or first[:6] != LUKS_MAGIC:
            ff.append(finding("OLX-150", "no LUKS magic at offset 0", label))
            return None, ff
        ver = struct.unpack(">H", first[6:8])[0]
        if ver == 1:
            if len(first) < 592:
                ff.append(finding("OLX-153", "LUKS1 header < 592 bytes", label))
                return None, ff
            vol = luks1_to_volume(parse_luks1_binary(first), label)
            vol["origin"] = "raw-header"
            return vol, ff
        if ver != 2:
            ff.append(finding("OLX-005", "version field = " + str(ver), label))
            return None, ff
        hdr_size = struct.unpack(">Q", first[8:16])[0]
        if hdr_size not in _LUKS2_VALID_HDR_SIZES or hdr_size * 2 > cap:
            ff.append(finding("OLX-005", "invalid LUKS2 hdr_size " + str(hdr_size), label))
            return None, ff
        f.seek(0)
        data = f.read(hdr_size * 2)
    if len(data) < hdr_size:
        ff.append(finding("OLX-153", "read " + str(len(data)) + " of " + str(hdr_size) + " bytes", label))
        return None, ff
    bh = parse_luks2_binary(data, 0)
    raw_json = data[LUKS2_BIN_SIZE:hdr_size].split(b"\x00", 1)[0]
    try:
        meta = json.loads(raw_json.decode("utf-8"))
    except (ValueError, UnicodeDecodeError) as e:
        ff.append(finding("OLX-150", "LUKS2 JSON area unreadable: " + type(e).__name__, label))
        return None, ff
    vol = luks2_json_to_volume(meta, label)
    vol["origin"] = "raw-header"
    vol["uuid"] = bh["uuid"]
    vol["label"] = bh["label"]
    vol["seqid"] = bh["seqid"]
    vol["metadata_size"] = hdr_size
    if CONFIG.get("verify_checksum", True) and bh["csum_alg"].lower() == "sha256":
        vol["checksum"] = luks2_checksum(data, 0, hdr_size) == bh["csum"][:32]
    if len(data) >= hdr_size * 2:
        sh = parse_luks2_binary(data, hdr_size)
        if sh["magic"] != LUKS2_MAGIC2: vol["secondary"] = "missing"
        elif sh["seqid"] != bh["seqid"] or sh["uuid"] != bh["uuid"]:
            vol["secondary"] = "mismatch (seqid " + str(sh["seqid"]) + " vs " + str(bh["seqid"]) + ")"
        else:
            ok2 = True
            if CONFIG.get("verify_checksum", True) and sh["csum_alg"].lower() == "sha256":
                ok2 = luks2_checksum(data, hdr_size, hdr_size) == sh["csum"][:32]
            vol["secondary"] = True if ok2 else "checksum mismatch"
    else: vol["secondary"] = "missing"
    return vol, ff

# ═══════════════════════════════════════════════════════════════
# LUKS2 JSON METADATA → NORMALISED VOLUME MODEL
# ═══════════════════════════════════════════════════════════════

def _sorted_items(d: Any) -> List[Tuple[str, Any]]:
    if not isinstance(d, dict): return []
    return sorted(((str(k), v) for k, v in d.items()), key=lambda kv: (_int(kv[0], 999), kv[0]))

def luks2_json_to_volume(meta: Dict[str, Any], source: str) -> Dict[str, Any]:
    digests = []
    bound: Set[str] = set()
    for did, d in _sorted_items(meta.get("digests")):
        if not isinstance(d, dict): continue
        kss = [str(x) for x in (d.get("keyslots") or [])]
        bound.update(kss)
        digests.append({"id": did, "type": str(d.get("type", "")), "hash": str(d.get("hash", "")),
                        "iterations": _int(d.get("iterations")), "keyslots": kss,
                        "segments": [str(x) for x in (d.get("segments") or [])]})
    have_digest_map = any(dg["keyslots"] for dg in digests)
    keyslots = []
    for kid, k in _sorted_items(meta.get("keyslots")):
        if not isinstance(k, dict): continue
        kdf = k.get("kdf") if isinstance(k.get("kdf"), dict) else {}
        area = k.get("area") if isinstance(k.get("area"), dict) else {}
        af = k.get("af") if isinstance(k.get("af"), dict) else {}
        keyslots.append({
            "id": kid, "type": str(k.get("type", "luks2")),
            "key_bits": (_int(k.get("key_size"), 0) or 0) * 8,
            "priority": {0: "ignore", 1: "normal", 2: "prefer"}.get(_int(k.get("priority"), 1) or 1, "normal")
            if not isinstance(k.get("priority"), str) else k.get("priority"),
            "kdf": str(kdf.get("type", "")).lower(), "iterations": _int(kdf.get("iterations")),
            "memory": _int(kdf.get("memory")), "time": _int(kdf.get("time")),
            "cpus": _int(kdf.get("cpus")), "hash": str(kdf.get("hash", "") or af.get("hash", "")),
            "area_cipher": str(area.get("encryption", "")).lower(),
            "area_key_bits": (_int(area.get("key_size"), 0) or 0) * 8,
            "af_stripes": _int(af.get("stripes")), "af_hash": str(af.get("hash", "")),
            "bound": (kid in bound) if have_digest_map else True,
        })
    segments = []
    for sid, s in _sorted_items(meta.get("segments")):
        if not isinstance(s, dict): continue
        integ = s.get("integrity")
        segments.append({"id": sid, "type": str(s.get("type", "")),
                         "encryption": str(s.get("encryption", "")).lower(),
                         "sector_size": _int(s.get("sector_size"), 512),
                         "integrity": (str(integ.get("type")) if isinstance(integ, dict) else
                                       (str(integ) if integ else None)),
                         "flags": [str(x) for x in (s.get("flags") or [])]})
    tokens = []
    for tid, t in _sorted_items(meta.get("tokens")):
        if isinstance(t, dict):
            tt = dict(t)
            tt["_id"] = tid
            tt["keyslots"] = [str(x) for x in (t.get("keyslots") or [])]
            tokens.append(tt)
    cfg = meta.get("config") if isinstance(meta.get("config"), dict) else {}
    req = cfg.get("requirements")
    reqs: List[str] = []
    if isinstance(req, dict):
        for v in req.values():
            if isinstance(v, list): reqs.extend(str(x) for x in v)
    elif isinstance(req, list): reqs = [str(x) for x in req]
    seg0 = next((s for s in segments if s["type"] == "crypt"), segments[0] if segments else None)
    key_bits = max([k["key_bits"] for k in keyslots] or [0])
    return {
        "format": "luks2", "source": source, "origin": "json", "uuid": str(meta.get("_uuid", "")),
        "label": str(meta.get("_label", "")), "seqid": _int(meta.get("_epoch")),
        "metadata_size": (_int(cfg.get("json_size"), 0) or 0) + LUKS2_BIN_SIZE if cfg.get("json_size") else None,
        "cipher": seg0["encryption"] if seg0 else "", "key_bits": key_bits,
        "sector_size": seg0["sector_size"] if seg0 else 512, "hash": "",
        "keyslots": keyslots, "tokens": tokens, "segments": segments, "digests": digests,
        "flags": [str(x) for x in (cfg.get("flags") or [])], "requirements": reqs,
        "checksum": None, "secondary": None, "corrupt_slots": [], "key_exposed": False, "notes": [],
    }

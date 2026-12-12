from __future__ import annotations

import re
from typing import Any, Dict, List, Optional, Set

from .cipher_analysis import analyze_cipher, cipher_strength, split_cipher
from .clevis_crypttab_parsers import decode_clevis_jwe
from .config import CONFIG
from .masking_helpers import _human_bytes, _int, _kib, mask_secret, mask_uuid
from .rule_catalogue import finding

# ═══════════════════════════════════════════════════════════════
# LUKS VOLUME AUDIT
# ═══════════════════════════════════════════════════════════════


_SECRET_FIELD_RE = re.compile(r"(pass(word|phrase)?|secret|^key$|plaintext|pin_value)", re.I)
_TOKEN_SAFE_FIELDS = {"type", "keyslots", "_id", "jwe", "tpm2-blob", "tpm2-policy-hash", "fido2-credential",
                      "fido2-salt", "fido2-rp", "tpm2_pubkey", "tpm2-pubkey", "tpm2_srk", "tpm2-srk",
                      "tpm2_salt", "tpm2-salt", "pkcs11-key", "pkcs11-uri", "tpm2-pin", "tpm2_pin",
                      "fido2-clientPin-required", "fido2-up-required", "fido2-uv-required",
                      "systemd-recovery", "key_description", "tpm2_pcrlock", "tpm2-pcrlock"}

def _token_pcrs(t: Dict[str, Any], *names: str) -> Optional[List[int]]:
    for n in names:
        if n in t:
            v = t[n]
            if isinstance(v, list): return [x for x in (_int(i) for i in v) if x is not None]
            sv = str(v).strip()
            if sv in ("", "(null)", "null", "-"): return []
            return [int(x) for x in re.findall(r"\d+", sv)]
    return None

def _truthy(v: Any) -> Optional[bool]:
    if isinstance(v, bool): return v
    if v is None: return None
    s = str(v).strip().lower()
    if s in ("true", "yes", "1"): return True
    if s in ("false", "no", "0"): return False
    return None

def audit_kdf(vol: Dict[str, Any], file: str) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    min_it = int(CONFIG.get("min_pbkdf2_iter", 1000000))
    crit_it = int(CONFIG.get("crit_pbkdf2_iter", 100000))
    min_mem = int(CONFIG.get("min_argon2_mem_kib", 1048576))
    crit_mem = int(CONFIG.get("crit_argon2_mem_kib", 262144))
    min_t = int(CONFIG.get("min_argon2_time", 4))
    token_slots = {s for t in vol["tokens"] for s in t.get("keyslots", [])}
    strong, weak = [], []
    for k in vol["keyslots"]:
        where = "keyslot " + k["id"] + (" (token-bound)" if k["id"] in token_slots else "")
        kdf = k["kdf"]
        if not kdf:
            out.append(finding("OLX-021", where + ": no KDF parameters", file))
            continue
        if kdf == "pbkdf2":
            if vol["format"] == "luks2":
                out.append(finding("OLX-010", where + ": pbkdf2 " + str(k.get("hash") or "") +
                                   " iterations=" + str(k.get("iterations")), file))
            it = k.get("iterations")
            if it is None: out.append(finding("OLX-021", where + ": iteration count missing", file))
            elif it < crit_it:
                out.append(finding("OLX-011", where + ": iterations=" + format(it, ",") +
                                   " (< " + format(crit_it, ",") + ")", file))
                weak.append(k["id"])
            elif it < min_it:
                out.append(finding("OLX-012", where + ": iterations=" + format(it, ",") +
                                   " (< " + format(min_it, ",") + ")", file))
                weak.append(k["id"])
            else: weak.append(k["id"]) if vol["format"] == "luks2" else None
            if str(k.get("hash", "")).lower() in ("sha1", "ripemd160"):
                out.append(finding("OLX-018", where + ": hash=" + str(k["hash"]), file))
        elif kdf.startswith("argon2"):
            mem, t, cpus = k.get("memory"), k.get("time"), k.get("cpus")
            if mem is None: out.append(finding("OLX-021", where + ": argon2 memory missing", file))
            elif mem < crit_mem:
                out.append(finding("OLX-014", where + ": " + kdf + " memory=" + _kib(mem), file))
                weak.append(k["id"])
            elif mem < min_mem:
                out.append(finding("OLX-013", where + ": " + kdf + " memory=" + _kib(mem) + " (< " +
                                   _kib(min_mem) + ")", file))
            elif kdf == "argon2id": strong.append(k["id"])
            if t is not None and t < min_t:
                out.append(finding("OLX-015", where + ": time cost=" + str(t) + " (< " + str(min_t) + ")", file))
            if kdf == "argon2i": out.append(finding("OLX-016", where + ": pbkdf=argon2i", file))
            if cpus == 1: out.append(finding("OLX-017", where + ": parallel=1", file))
        else: out.append(finding("OLX-021", where + ": unknown kdf '" + kdf + "'", file))
    if strong and weak:
        out.append(finding("OLX-020", "strong slot(s) " + ",".join(strong) + " vs weak slot(s) " +
                           ",".join(weak), file))
    if vol["format"] == "luks1" and str(vol.get("hash", "")).lower() in ("sha1", "ripemd160") and \
            not any(f["rule"] == "OLX-018" for f in out):
        out.append(finding("OLX-018", "LUKS1 hash spec=" + str(vol["hash"]), file))
    for d in vol["digests"]:
        if d.get("type") == "pbkdf2" and d.get("iterations") is not None and d["iterations"] < 1000:
            out.append(finding("OLX-019", "digest " + d["id"] + ": iterations=" + str(d["iterations"]), file))
    return out

def audit_cipher(vol: Dict[str, Any], file: str) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    tag = "LUKS2 segment" if vol["format"] == "luks2" else "LUKS1"
    seen: Set[str] = set()
    for s in vol["segments"]:
        if s["type"] != "crypt" or not s["encryption"]: continue
        key = s["encryption"] + str(vol["key_bits"])
        if key in seen: continue
        seen.add(key)
        out.extend(analyze_cipher(s["encryption"], vol["key_bits"], file, tag + " " + s["id"],
                                  sector_size=s["sector_size"] if vol["format"] == "luks2" else None))
    if vol["format"] == "luks2" and vol["cipher"]:
        dstr = cipher_strength(vol["cipher"], vol["key_bits"])
        for k in vol["keyslots"]:
            if k["area_cipher"] and k["area_key_bits"]:
                ks = cipher_strength(k["area_cipher"], k["area_key_bits"])
                amode, dmode = split_cipher(k["area_cipher"])[1], split_cipher(vol["cipher"])[1]
                if ks < dstr or amode == "ecb" or (amode == "cbc" and dmode == "xts"):
                    out.append(finding("OLX-041", "keyslot " + k["id"] + ": " + k["area_cipher"] + "/" +
                                       str(k["area_key_bits"]) + " vs data " + vol["cipher"] + "/" +
                                       str(vol["key_bits"]), file))
    return out

def audit_keyslots(vol: Dict[str, Any], file: str) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    ks = vol["keyslots"]
    n = len(ks)
    mx = int(CONFIG.get("max_keyslots", 3))
    ids = [k["id"] for k in ks]
    if n == 0: out.append(finding("OLX-053", "0 active keyslots", file))
    elif n >= 6: out.append(finding("OLX-051", str(n) + " active keyslots: " + ",".join(ids), file))
    elif n > mx:
        out.append(finding("OLX-050", str(n) + " active keyslots (max " + str(mx) + "): " + ",".join(ids), file))
    elif n == 1: out.append(finding("OLX-055", "only keyslot " + ids[0], file))
    for c in vol.get("corrupt_slots", []):
        out.append(finding("OLX-052", "LUKS1 keyslot " + c + " has an invalid state marker", file))
    for k in ks:
        if not k.get("bound", True):
            out.append(finding("OLX-052", "keyslot " + k["id"] + " not referenced by any digest", file))
        if k.get("af_stripes") is not None and k["af_stripes"] != 4000:
            out.append(finding("OLX-054", "keyslot " + k["id"] + ": AF stripes=" + str(k["af_stripes"]), file))
    token_slots: Dict[str, str] = {}
    for t in vol["tokens"]:
        for s in t.get("keyslots", []):
            token_slots[s] = str(t.get("type", "?"))
            if s not in ids:
                out.append(finding("OLX-052", "token " + str(t.get("_id")) + " (" + str(t.get("type")) +
                                   ") references missing keyslot " + s, file))
    for k in ks:
        if str(k.get("priority", "")).lower() == "prefer" and k["id"] in token_slots and \
                token_slots[k["id"]] != "systemd-recovery":
            out.append(finding("OLX-056", "keyslot " + k["id"] + " (" + token_slots[k["id"]] + ") priority=prefer", file))
    hw = {s for s, tp in token_slots.items() if tp != "systemd-recovery"}
    if ks and all(k["id"] in hw for k in ks):
        out.append(finding("OLX-057", "every keyslot is bound to a hardware token", file))
    if any(str(t.get("type")) == "systemd-recovery" for t in vol["tokens"]):
        out.append(finding("OLX-058", "systemd-recovery token present", file))
    return out

def audit_tpm2_token(t: Dict[str, Any], file: str) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    where = "token " + str(t.get("_id")) + " systemd-tpm2 → slot " + ",".join(t.get("keyslots", []) or ["?"])
    pin = _truthy(t.get("tpm2-pin", t.get("tpm2_pin")))
    pcrs = _token_pcrs(t, "tpm2-pcrs", "tpm2-hash-pcrs", "tpm2_hash_pcrs")
    pub = t.get("tpm2_pubkey", t.get("tpm2-pubkey"))
    has_pub = bool(pub) and str(pub).strip() not in ("(null)", "null", "")
    pub_pcrs = _token_pcrs(t, "tpm2_pubkey_pcrs", "tpm2-pubkey-pcrs") or []
    pcrlock = bool(t.get("tpm2_pcrlock") or t.get("tpm2-pcrlock"))
    bank = str(t.get("tpm2-pcr-bank", t.get("tpm2_pcr_bank", "")) or "").lower()
    if pin: out.append(finding("OLX-066", where + ": tpm2-pin=true", file))
    else: out.append(finding("OLX-060", where + ": tpm2-pin=" + str(pin if pin is not None else "absent"), file))
    all_pcrs = sorted(set((pcrs or []) + pub_pcrs))
    if has_pub or pcrlock:
        out.append(finding("OLX-064", where + ": signed policy" + (" pcrs=" + "+".join(str(x) for x in pub_pcrs)
                                                                 if pub_pcrs else "") + (" pcrlock" if pcrlock else ""), file))
    if not all_pcrs and not pcrlock:
        out.append(finding("OLX-062", where + ": no PCRs bound", file,
                           severity="critical" if not pin else "high"))
    elif all_pcrs == [7] and not has_pub and not pcrlock: out.append(finding("OLX-061", where + ": PCRs=7 only", file))
    if bank == "sha1": out.append(finding("OLX-063", where + ": pcr bank sha1", file))
    salt_keys = ("tpm2_srk", "tpm2-srk", "tpm2_salt", "tpm2-salt", "tpm2_seal_key_handle")
    if not any(_truthy(t.get(k)) is not False and t.get(k) not in (None, "", "(null)") for k in salt_keys):
        out.append(finding("OLX-065", where + ": no SRK / session-salt metadata", file))
    return out

def audit_fido2_token(t: Dict[str, Any], file: str) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    where = "token " + str(t.get("_id")) + " systemd-fido2 → slot " + ",".join(t.get("keyslots", []) or ["?"])
    up = _truthy(t.get("fido2-up-required"))
    cp = _truthy(t.get("fido2-clientPin-required"))
    uv = _truthy(t.get("fido2-uv-required"))
    if up is False:
        out.append(finding("OLX-070", where + ": fido2-up-required=false", file,
                           severity="high" if cp is False else None))
    if cp is False: out.append(finding("OLX-071", where + ": fido2-clientPin-required=false", file))
    if uv is False: out.append(finding("OLX-072", where + ": fido2-uv-required=false", file))
    return out

def audit_clevis_cfg(c: Dict[str, Any], file: str, where: str, line: int = 0,
                     top: bool = True) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    pin = c.get("pin", "")
    if top: out.append(finding("OLX-084", where + ": pin=" + pin, file, line))
    if pin == "tang":
        url = str(c.get("url", ""))
        if url.lower().startswith("http://"): out.append(finding("OLX-080", where + ": tang url " + url, file, line))
        if "thp" in c and not c.get("thp") and not c.get("adv"):
            out.append(finding("OLX-085", where + ": no thp pinned for " + url, file, line))
        if top: out.append(finding("OLX-081", where + ": single tang binding (" + url + ")", file, line))
    elif pin == "tpm2":
        if not str(c.get("pcr_ids", "")).strip():
            out.append(finding("OLX-082", where + ": tpm2 pin without pcr_ids", file, line))
        if str(c.get("pcr_bank", "")).lower() == "sha1":
            out.append(finding("OLX-063", where + ": clevis tpm2 pcr_bank sha1", file, line))
    elif pin == "sss":
        subs = c.get("pins") or []
        t = c.get("t") or 1
        kinds = [s.get("pin") for s in subs]
        if t <= 1 and len(subs) > 1:
            out.append(finding("OLX-083", where + ": sss t=" + str(t) + " pins=" + ",".join(str(k) for k in kinds),
                               file, line))
        if t <= 1 and subs and all(k == "tang" for k in kinds):
            out.append(finding("OLX-081", where + ": sss t=1 over tang-only pins", file, line))
        for s in subs: out.extend(audit_clevis_cfg(s, file, where + " → " + str(s.get("pin")), line, top=False))
    return out

def audit_tokens(vol: Dict[str, Any], file: str) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for t in vol["tokens"]:
        tp = str(t.get("type", ""))
        if tp == "systemd-tpm2": out.extend(audit_tpm2_token(t, file))
        elif tp == "systemd-fido2": out.extend(audit_fido2_token(t, file))
        elif tp == "systemd-pkcs11":
            out.append(finding("OLX-073", "token " + str(t.get("_id")) + " systemd-pkcs11", file))
        elif tp == "clevis":
            cfg = decode_clevis_jwe(t.get("jwe")) if t.get("jwe") else {}
            where = "token " + str(t.get("_id")) + " clevis → slot " + ",".join(t.get("keyslots", []) or ["?"])
            if cfg: out.extend(audit_clevis_cfg(cfg, file, where))
            else: out.append(finding("OLX-084", where + ": pin config not visible (use `clevis luks list`)", file))
        elif tp == "systemd-recovery": pass
        else: out.append(finding("OLX-074", "token " + str(t.get("_id")) + " type=" + tp, file))
        for k, v in t.items():
            if k in _TOKEN_SAFE_FIELDS or k.startswith("_"): continue
            if _SECRET_FIELD_RE.search(k) and isinstance(v, str) and v and v.lower() not in ("true", "false"):
                out.append(finding("OLX-075", "token " + str(t.get("_id")) + " field '" + k + "' = " +
                                   mask_secret(v), file))
    return out

def audit_format(vol: Dict[str, Any], file: str) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    if vol["format"] == "luks1":
        out.append(finding("OLX-001", "LUKS1 header, " + str(len(vol["keyslots"])) + " active slot(s), cipher " +
                           vol["cipher"], file))
    if vol.get("checksum") is False: out.append(finding("OLX-002", "primary header SHA-256 does not match", file))
    sec = vol.get("secondary")
    if sec not in (None, True): out.append(finding("OLX-003", "secondary header: " + str(sec), file))
    if vol.get("requirements"): out.append(finding("OLX-006", "requirements: " + ",".join(vol["requirements"]), file))
    ms = vol.get("metadata_size")
    if vol["format"] == "luks2" and ms and ms <= 16384 and len(vol["tokens"]) >= 2:
        out.append(finding("OLX-007", "metadata area " + _human_bytes(ms) + " with " + str(len(vol["tokens"])) +
                           " tokens", file))
    if vol.get("seqid") and vol["seqid"] > 1000:
        out.append(finding("OLX-008", "seqid/epoch=" + str(vol["seqid"]), file))
    return out

def audit_segments(vol: Dict[str, Any], file: str) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    integ_any = False
    for s in vol["segments"]:
        if s["type"] == "linear": out.append(finding("OLX-136", "segment " + s["id"] + " type=linear", file))
        integ = (s.get("integrity") or "").lower()
        if integ:
            integ_any = True
            if integ.startswith("crc"):
                out.append(finding("OLX-133", "segment " + s["id"] + " integrity=" + integ, file))
            else: out.append(finding("OLX-134", "segment " + s["id"] + " integrity=" + integ, file))
        if "aead" in s.get("encryption", "") or "poly1305" in s.get("encryption", ""): integ_any = True
    if not integ_any and vol["segments"]: out.append(finding("OLX-132", "no integrity profile on data segment", file))
    flags = [f.lower() for f in vol.get("flags", [])]
    if "allow-discards" in flags: out.append(finding("OLX-135", "persistent flags: " + ",".join(flags), file))
    perf = [f for f in flags if "workqueue" in f or f == "same-cpu-crypt" or f == "submit-from-crypt-cpus"]
    if perf: out.append(finding("OLX-137", "flags: " + ",".join(perf), file))
    return out

def volume_summary(vol: Dict[str, Any]) -> Dict[str, Any]:
    kdfs = []
    for k in vol["keyslots"]:
        if k["kdf"] == "pbkdf2": kdfs.append(k["id"] + ":pbkdf2/" + str(k.get("iterations")))
        elif k["kdf"]: kdfs.append(k["id"] + ":" + k["kdf"] + "/" + _kib(k.get("memory")) + "/t" + str(k.get("time")))
    integ = [s.get("integrity") for s in vol["segments"] if s.get("integrity")]
    return {
        "role": vol["format"].upper() + " (" + vol.get("origin", "?") + ")",
        "uuid": mask_uuid(vol.get("uuid", "")) or "-",
        "cipher": (vol.get("cipher") or "-") + " / " + str(vol.get("key_bits")) + " bit",
        "sector": str(vol.get("sector_size")),
        "keyslots": str(len(vol["keyslots"])) + " active",
        "kdf": ", ".join(kdfs) or "-",
        "tokens": ", ".join(str(t.get("_id")) + ":" + str(t.get("type")) for t in vol["tokens"]) or "none",
        "integrity": ", ".join(str(x) for x in integ) or "none",
        "flags": ", ".join(vol.get("flags") or []) or "none",
        "checksum": {True: "ok", False: "MISMATCH", None: "n/a"}.get(vol.get("checksum"), "n/a"),
    }

def audit_volume(vol: Dict[str, Any], file: str) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    for fn, name in ((audit_format, "format"), (audit_kdf, "kdf"), (audit_cipher, "cipher"),
                     (audit_keyslots, "keyslots"), (audit_tokens, "tokens"), (audit_segments, "segments")):
        _safe_run(ff, lambda fn=fn: fn(vol, file), file + " [" + name + "]")
    if vol.get("key_exposed"): ff.append(finding("OLX-140", "volume key dump present in input (value redacted)", file))
    return ff

def _safe_run(ff: List[Dict[str, Any]], fn: Any, display: str) -> None:
    try:
        ff.extend(fn())
    except Exception as e:  # never let one check kill the audit
        ff.append(finding("OLX-151", type(e).__name__ + ": " + str(e), display))

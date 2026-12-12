from __future__ import annotations

import re
from typing import Any, Dict, List, Optional, Tuple

from .rule_catalogue import finding

# ═══════════════════════════════════════════════════════════════
# CIPHER ANALYSIS  (shared by LUKS, plain mode, dmsetup, crypttab)
# ═══════════════════════════════════════════════════════════════


_LEGACY_CIPHERS = ("des", "des3_ede", "3des", "blowfish", "cast5", "cast6", "anubis", "khazad", "tea",
                   "xtea", "arc4", "rc4", "idea", "seed", "camellia64")

def split_cipher(spec: str) -> Tuple[str, str, str]:
    """'aes-xts-plain64' → ('aes','xts','plain64'); 'capi:xts(aes)-plain64' handled too."""
    s = spec.lower().strip()
    m = re.match(r"^capi:(\w+)\((\w+)\)-?(\S*)$", s)
    if m: return m.group(2), m.group(1), m.group(3)
    parts = s.split("-", 2)
    while len(parts) < 3: parts.append("")
    return parts[0], parts[1], parts[2]

def analyze_cipher(spec: str, key_bits: int, file: str, where: str, line: int = 0,
                   sector_size: Optional[int] = None) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    if not spec: return out
    base, mode, iv = split_cipher(spec)
    ev = where + ": " + spec + (" / " + str(key_bits) + "-bit key" if key_bits else "")
    if base in ("cipher_null", "null") or spec.startswith("cipher_null"):
        out.append(finding("OLX-035", ev, file, line))
        return out
    if mode == "ecb": out.append(finding("OLX-032", ev, file, line))
    elif not mode and base in ("aes", "serpent", "twofish"):
        out.append(finding("OLX-030", ev + " (bare cipher name = cbc-plain)", file, line))
    if any(base == c or base.startswith(c) for c in _LEGACY_CIPHERS): out.append(finding("OLX-036", ev, file, line))
    if mode == "cbc":
        if iv.startswith("essiv"): out.append(finding("OLX-031", ev, file, line))
        elif iv in ("plain", "plain64", "plain64be", "null", ""): out.append(finding("OLX-030", ev, file, line))
        elif iv.startswith("benbi") or iv.startswith("lmk") or iv.startswith("tcw"):
            out.append(finding("OLX-031", ev, file, line, title="Legacy CBC IV mode (" + iv + ")"))
    if mode == "xts":
        if key_bits and key_bits <= 128:
            out.append(finding("OLX-034", ev, file, line, severity="high",
                               title="XTS with " + str(key_bits) + "-bit key (= AES-" + str(key_bits // 2) + ")"))
        elif key_bits == 256: out.append(finding("OLX-033", ev, file, line))
    elif mode not in ("ecb",) and key_bits and key_bits < 256 and "adiantum" not in spec and "chacha" not in base:
        out.append(finding("OLX-034", ev, file, line))
    if iv == "plain": out.append(finding("OLX-037", ev, file, line))
    if "adiantum" in spec or "chacha" in base or "xchacha" in spec: out.append(finding("OLX-039", ev, file, line))
    if base in ("serpent", "twofish") and mode == "xts": out.append(finding("OLX-040", ev, file, line))
    if sector_size is not None and sector_size == 512 and where.startswith("LUKS2"):
        out.append(finding("OLX-038", where + ": sector_size 512", file, line))
    return out

def cipher_strength(spec: str, key_bits: int) -> int:
    base, mode, iv = split_cipher(spec)
    if base.startswith("cipher_null") or mode == "ecb": return 0
    eff = key_bits // 2 if mode == "xts" else key_bits
    score = eff
    if mode == "cbc": score -= 64
    return score

from __future__ import annotations

import base64
import binascii
import json
import re
from typing import Any, Dict, Optional

from .config import CONFIG

# ═══════════════════════════════════════════════════════════════
# MASKING & SMALL HELPERS
# ═══════════════════════════════════════════════════════════════


_UUID_RE = re.compile(r"\b([0-9a-fA-F]{8})-([0-9a-fA-F]{4})-([0-9a-fA-F]{4})-([0-9a-fA-F]{4})-([0-9a-fA-F]{12})\b")
_HEXKEY_RE = re.compile(r"\b[0-9a-fA-F]{32,}\b")

def mask_secret(s: Any) -> str:
    s = "" if s is None else str(s)
    if CONFIG.get("show_secrets"): return s
    if not s: return "''"
    if "\n" in s or len(s) > 64: return "<" + str(len(s)) + " chars, masked>"
    if len(s) <= 6: return "*" * len(s)
    return s[:2] + "*" * min(10, max(4, len(s) - 4)) + s[-2:]

def mask_uuid(s: Any) -> str:
    """Partially mask UUIDs (keep first 8 / last 4 hex digits for correlation)."""
    s = "" if s is None else str(s)
    if CONFIG.get("show_secrets"): return s
    return _UUID_RE.sub(lambda m: m.group(1) + "-****-****-****-********" + m.group(5)[-4:], s)

def mask_key(s: Any) -> str:
    """Volume keys are NEVER shown, even with show_secrets."""
    s = "" if s is None else str(s)
    return _HEXKEY_RE.sub(lambda m: "<" + str(len(m.group(0)) * 4) + "-bit key REDACTED>", s)

def scrub(s: Any) -> str:
    return mask_uuid(mask_key(s))

def _int(v: Any, default: Optional[int] = None) -> Optional[int]:
    try:
        if isinstance(v, bool): return default
        if isinstance(v, (int, float)): return int(v)
        m = re.match(r"\s*(-?\d+)", str(v))
        return int(m.group(1)) if m else default
    except (TypeError, ValueError):
        return default

def _cstr(b: bytes) -> str:
    return b.split(b"\x00", 1)[0].decode("ascii", "replace").strip()

def _b64url_json(s: str) -> Optional[Dict[str, Any]]:
    try:
        pad = "=" * (-len(s) % 4)
        raw = base64.urlsafe_b64decode(s + pad)
        d = json.loads(raw.decode("utf-8", "replace"))
        return d if isinstance(d, dict) else None
    except (ValueError, binascii.Error, UnicodeDecodeError):
        return None

def _human_bytes(n: Optional[int]) -> str:
    if n is None: return "?"
    v = float(n)
    for u in ("B", "KiB", "MiB", "GiB", "TiB"):
        if v < 1024 or u == "TiB":
            return (str(int(v)) if v == int(v) else "%.1f" % v) + " " + u
        v /= 1024.0
    return str(n)

def _kib(n: Optional[int]) -> str:
    return "?" if n is None else _human_bytes(n * 1024)

def _mode_str(m: int) -> str:
    return "%04o" % (m & 0o7777)

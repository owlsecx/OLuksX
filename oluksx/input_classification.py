from __future__ import annotations

import re
from pathlib import Path
from typing import Dict, Optional

from .luks_parser import is_luks_image

# ═══════════════════════════════════════════════════════════════
# INPUT CLASSIFICATION
# ═══════════════════════════════════════════════════════════════


KINDS: Dict[str, str] = {
    "header": "Raw LUKS header (device / image)",
    "dump": "cryptsetup luksDump text",
    "json": "LUKS2 JSON metadata (--dump-json-metadata)",
    "crypttab": "/etc/crypttab",
    "fstab": "/etc/fstab",
    "clevis": "clevis luks list output",
    "dmsetup": "dmsetup table output",
}

def classify(p: Path) -> Optional[str]:
    name = p.name.lower()
    if p.is_block_device() if hasattr(p, "is_block_device") else False: return "header"
    if is_luks_image(p): return "header"
    if name == "crypttab" or name.endswith(".crypttab"): return "crypttab"
    if name == "fstab" or name.endswith(".fstab"): return "fstab"
    try:
        with open(p, "rb") as f:
            head = f.read(65536)
    except OSError:
        return None
    if b"\x00" in head[:4096]: return None
    t = head.decode("utf-8", "replace")
    if "LUKS header information" in t or re.search(r"^Version:\s*[12]\s*$", t, re.M): return "dump"
    st = t.lstrip()
    if st.startswith("{") and '"keyslots"' in t and '"segments"' in t: return "json"
    if re.search(r"^\s*\d+:\s*(tang|tpm2|sss)\s+'", t, re.M): return "clevis"
    if re.search(r"\bcrypt\s+\S+-\S+\s+\S+\s+\d+\s+\S+", t): return "dmsetup"
    if re.search(r"^\s*\S+\s+(UUID=|/dev/)\S+\s+\S+(\s+\S+)?\s*$", t, re.M) and "swap" not in t[:0]:
        if re.search(r"^\s*\S+\s+\S+\s+(ext[234]|xfs|btrfs|swap|tmpfs|vfat|f2fs)\s", t, re.M): return "fstab"
        return "crypttab"
    return None

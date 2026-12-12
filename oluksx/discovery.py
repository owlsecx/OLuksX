from __future__ import annotations

import re
from pathlib import Path
from typing import List, Tuple

from .clevis_crypttab_parsers import parse_crypttab
from .context import Ctx
from .input_classification import classify
from .system_audit import _RANDOM_KEYS, _pok, _read_text, find_header_backups

# ═══════════════════════════════════════════════════════════════
# DISCOVERY
# ═══════════════════════════════════════════════════════════════


def discover(ctx: Ctx, devices: bool = False) -> List[Tuple[Path, str]]:
    base = ctx.root if ctx.root is not None else Path("/")
    out: List[Tuple[Path, str]] = []
    for rel, kind in (("etc/crypttab", "crypttab"), ("etc/fstab", "fstab")):
        p = base / rel
        if _pok(p, "is_file"): out.append((p, kind))
    for p in find_header_backups(Ctx(str(base))): out.append((p, "header"))
    for d in ("etc/luks", "root/luks"):
        dd = base / d
        if _pok(dd, "is_dir"):
            for p in sorted(dd.glob("*")):
                if _pok(p, "is_file") and (p.suffix in (".txt", ".dump", ".json")):
                    k = classify(p)
                    if k in ("dump", "json", "clevis"): out.append((p, k))
    if devices and ctx.live:
        ct = base / "etc/crypttab"
        if _pok(ct, "is_file"):
            ents, _ = parse_crypttab(_read_text(ct))
            for e in ents:
                src = e["source"]
                m = re.match(r"^(UUID|PARTUUID|LABEL|PARTLABEL)=(.+)$", src)
                dev = Path("/dev/disk/by-" + m.group(1).lower()) / m.group(2) if m else Path(src)
                if _pok(dev, "exists") and "plain" not in e["options"] and e["key"] not in _RANDOM_KEYS:
                    out.append((dev, "header"))
    return out

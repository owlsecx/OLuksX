from __future__ import annotations

import os
from pathlib import Path
from typing import Optional

# ═══════════════════════════════════════════════════════════════
# CONTEXT  (offline root resolution — read-only)
# ═══════════════════════════════════════════════════════════════


class Ctx:
    def __init__(self, root: Optional[str] = None, live: bool = False) -> None:
        self.root: Optional[Path] = Path(root).expanduser().resolve() if root else None
        self.live = live and self.root is None

    def real(self, p: str) -> Path:
        if self.root is None: return Path(p)
        return self.root / str(p).lstrip("/")

    def label(self, p: Path) -> str:
        s = str(p)
        if self.root is not None:
            r = str(self.root)
            if s.startswith(r): return "/" + s[len(r):].lstrip("/")
        return s

def safe_stat(p: Path) -> Optional[os.stat_result]:
    try:
        return p.stat()
    except OSError:
        return None

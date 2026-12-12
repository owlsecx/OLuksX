from __future__ import annotations

from typing import Any, Dict, List, Optional, Set

from .audit_scoring import grade_color
from .colour_design_system import C, color
from .finding_model import CATEGORIES, SEVERITIES, _SEV_COLOR, _SEV_RANK, sev_label
from .ui_primitives import ok, print_header, section, table

# ═══════════════════════════════════════════════════════════════
# RENDERING
# ═══════════════════════════════════════════════════════════════


def score_bar(score: int, width: int = 24) -> str:
    filled = int(width * max(0, min(100, score)) / 100)
    clr = C.GREEN if score >= 75 else (C.YELLOW if score >= 45 else C.RED)
    return color("█" * filled, clr) + color("░" * (width - filled), C.DIM)

def render_summary(rep: Dict[str, Any]) -> None:
    s = rep.get("summary") or {}
    if not s:
        return
    section("Effective configuration — " + str(s.get("role", rep.get("role", "?"))))
    for k, v in s.items():
        if k == "role":
            continue
        vs = str(v)[:80]
        print("  │ " + color(str(k).ljust(18), C.DIM) + color(vs, C.ORANGE if any(w in vs for w in ('disabled', 'plaintext', 'allow', '0.0.0.0', 'http://', 'inline')) else C.WHITE))

def render_findings(rep: Dict[str, Any], verbose: bool = True,
                    categories: Optional[List[str]] = None) -> None:
    ff = [f for f in rep["findings"] if not categories or f["category"] in categories]
    if not ff:
        ok("No findings in scope.")
        return
    cur = None
    for f in sorted(ff, key=lambda x: (list(CATEGORIES).index(x["category"])
                                       if x["category"] in CATEGORIES else 99,
                                       -_SEV_RANK.get(x["severity"], 0))):
        if f["category"] != cur:
            cur = f["category"]
            section(CATEGORIES.get(cur, cur))
        loc = f["file"] + (":" + str(f["line"]) if f["line"] else "")
        print("  │ " + sev_label(f["severity"]) + " " + color(f["rule"], C.DIM) + "  " +
              color(f["title"], C.WHITE + C.BOLD))
        if f["evidence"]:
            print("  │      " + color("evidence: ", C.DIM) + color(f["evidence"], C.CYAN))
        if loc:
            print("  │      " + color("location: ", C.DIM) + color(loc, C.DIM))
        if verbose and f["severity"] not in ("info", "pass"):
            refs = " ".join(x for x in (f["cwe"], ("ATT&CK " + f["mitre"]) if f["mitre"] else "")
                            if x)
            if refs:
                print("  │      " + color("refs:     ", C.DIM) + color(refs, C.MAGENTA))
            if f["fix"] and f["fix"] != "—":
                print("  │      " + color("fix:      ", C.DIM) + color(f["fix"], C.GREEN))

def render_score(sc: Dict[str, Any], label: str = "Score") -> None:
    g = sc["grade"]
    print()
    print("  " + color(label.ljust(10), C.BOLD) + score_bar(sc["score"]) + "  " +
          color(str(sc["score"]).rjust(3) + "/100", C.WHITE) + "   grade " +
          color(g, grade_color(g) + C.BOLD))
    cnt = sc["counts"]
    parts = []
    for s in SEVERITIES[:5]:
        if cnt.get(s):
            parts.append(color(str(cnt[s]) + " " + s, _SEV_COLOR[s]))
    print("  " + " " * 10 + (" · ".join(parts) if parts else color("no issues", C.GREEN)))

def render_report(rep: Dict[str, Any], verbose: bool = True) -> None:
    print_header("OLuksX — " + rep["target"])
    render_summary(rep)
    render_findings(rep, verbose=verbose)
    render_score(rep["score"])

def render_result(result: Dict[str, Any], verbose: bool = True) -> None:
    for r in result["reports"]:
        render_report(r, verbose)
    if len(result["reports"]) > 1:
        print_header("Overall")
        rows = []
        for r in result["reports"]:
            sc = r["score"]
            rows.append([r["target"], str(r.get("role", "-"))[:22],
                         color(sc["grade"], grade_color(sc["grade"])),
                         str(sc["score"]), str(sc["counts"]["critical"]),
                         str(sc["counts"]["high"]), str(sc["counts"]["medium"])])
        table(["Target", "Role", "Grade", "Score", "Crit", "High", "Med"], rows, max_col=50)
        render_score(result["overall"], "Overall")
    print()

def top_actions(result: Dict[str, Any], n: int = 5) -> List[Dict[str, Any]]:
    seen: Set[str] = set()
    out = []
    for r in result["reports"]:
        for f in r["findings"]:
            if f["severity"] in ("info", "pass") or f["rule"] in seen:
                continue
            seen.add(f["rule"])
            out.append(f)
    return sorted(out, key=lambda f: -_SEV_RANK.get(f["severity"], 0))[:n]

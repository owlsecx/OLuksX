from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Set, Tuple

from .identity_constants import __version__
from .audit_scoring import compute_score, dedupe, sort_findings
from .context import Ctx
from .finding_model import _SEV_RANK, sev_at_least
from .input_classification import classify
from .masking_helpers import scrub
from .per_input_auditors import _new_report, audit_clevis_text, audit_dmsetup_text, audit_dump_text, audit_header_file, audit_json_text, load_system_file
from .rule_catalogue import finding
from .system_audit import SystemModel, _read_text, audit_system, system_summary
from .ui_primitives import stamp

# ═══════════════════════════════════════════════════════════════
# ORCHESTRATION
# ═══════════════════════════════════════════════════════════════


def audit_targets(inputs: List[Tuple[Path, str]], ctx: Ctx, system: bool = True) -> Dict[str, Any]:
    sm = SystemModel(ctx)
    reports: List[Dict[str, Any]] = []
    sys_extra: List[Dict[str, Any]] = []
    seen: Set[str] = set()
    for p, kind in inputs:
        try:
            key = str(p.resolve())
        except OSError:
            key = str(p)
        if key in seen: continue
        seen.add(key)
        label = ctx.label(p)
        try:
            if kind == "auto": kind = classify(p) or ""
            if kind == "header": reports.append(audit_header_file(p, label, sm))
            elif kind in ("crypttab", "fstab"): sys_extra.extend(load_system_file(p, kind, label, sm))
            elif kind in ("dump", "json", "clevis", "dmsetup"):
                text = _read_text(p, 8 * 1048576)
                if kind == "dump": reports.append(audit_dump_text(text, label, sm, p))
                elif kind == "json": reports.append(audit_json_text(text, label, sm, p))
                elif kind == "clevis": reports.append(audit_clevis_text(text, label, sm))
                else: reports.append(audit_dmsetup_text(text, label, sm))
            else:
                rep = _new_report(label, "unknown")
                rep["findings"].append(finding("OLX-150", "could not classify input", label))
                reports.append(rep)
        except PermissionError:
            rep = _new_report(label, kind or "unknown")
            rep["findings"].append(finding("OLX-150", "permission denied (run as root for devices)", label))
            reports.append(rep)
        except OSError as e:
            rep = _new_report(label, kind or "unknown")
            rep["findings"].append(finding("OLX-150", type(e).__name__ + ": " + str(e)[:100], label))
            reports.append(rep)
    if system and (sm.crypttab or sm.fstab or sys_extra or ctx.root is not None or ctx.live):
        rep = _new_report("system: " + (str(ctx.root) if ctx.root else ("localhost" if ctx.live else "crypttab/fstab")),
                          "system")
        rep["role"] = "system layout"
        rep["findings"] = sys_extra + audit_system(sm)
        rep["summary"] = system_summary(sm)
        reports.append(rep)
    for r in reports:
        for f in r["findings"]: f["evidence"] = scrub(f["evidence"])
        r["findings"] = sort_findings(dedupe(r["findings"]))
        r["score"] = compute_score(r["findings"])
    allf = [f for r in reports for f in r["findings"]]
    return {"tool": "OLuksX", "version": __version__, "generated": stamp(),
            "root": str(ctx.root) if ctx.root else "", "reports": reports,
            "overall": compute_score(allf)}

def filter_min(result: Dict[str, Any], min_sev: str) -> Dict[str, Any]:
    if not min_sev or min_sev == "pass": return result
    out = dict(result)
    out["reports"] = []
    for r in result["reports"]:
        rr = dict(r)
        rr["findings"] = [f for f in r["findings"] if sev_at_least(f["severity"], min_sev)]
        out["reports"].append(rr)
    return out

def worst_severity(result: Dict[str, Any]) -> str:
    worst = "pass"
    for r in result["reports"]:
        for f in r["findings"]:
            if _SEV_RANK.get(f["severity"], 0) > _SEV_RANK.get(worst, 0): worst = f["severity"]
    return worst

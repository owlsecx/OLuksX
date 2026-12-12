from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .identity_constants import __author__, __edition__, __license__, __website__
from .colour_design_system import C, color
from .config import CONFIG, _CONFIG_FILE, _DEFAULT_CONFIG, save_config
from .context import Ctx
from .demo_selftest import run_demo
from .discovery import discover
from .finding_model import CATEGORIES, SEVERITIES, _SEV_PENALTY, sev_label
from .hardened_templates import TEMPLATES, explain_rule
from .input_classification import KINDS, classify
from .orchestration import audit_targets, filter_min
from .rendering import render_findings, render_result, top_actions
from .rule_catalogue import RULES
from .save_clipboard import _safe_name, offer_clipboard, offer_export, offer_save
from .ui_primitives import ask, confirm, err, hint, info, ok, print_header, section, spinner_run, table, warn

# ═══════════════════════════════════════════════════════════════
# INTERACTIVE MODULES
# ═══════════════════════════════════════════════════════════════


_LAST: Dict[str, Any] = {}

def _ask_path(prompt: str, must_dir: bool = False, allow_dir: bool = False) -> Optional[Path]:
    raw = ask(prompt).strip().strip("'\"")
    if not raw:
        err("No path entered.")
        return None
    p = Path(raw).expanduser()
    if must_dir and not p.is_dir():
        err("Not a directory: " + str(p))
        return None
    if not (p.exists() or str(p).startswith("/dev/")):
        err("Not found: " + str(p))
        return None
    if p.is_dir() and not (must_dir or allow_dir):
        err("Expected a file: " + str(p))
        return None
    return p

def _show_result(res: Dict[str, Any], label: str) -> None:
    _LAST["result"] = res
    shown = filter_min(res, CONFIG.get("min_severity", "info"))
    render_result(shown, verbose=True)
    acts = top_actions(res)
    if acts:
        section("Top actions")
        for f in acts:
            print("  │ " + sev_label(f["severity"]) + " " + color(f["rule"], C.DIM) + " " + color(f["title"], C.WHITE))
    offer_export(res, label)

def _run_and_show(inputs: List[Tuple[Path, str]], ctx: Ctx, label: str) -> None:
    if not inputs:
        warn("Nothing to audit.")
        return
    res = spinner_run(lambda: audit_targets(inputs, ctx), "auditing")
    _show_result(res, label)

def module_header() -> None:
    print_header("Audit raw LUKS header (device or image) — read-only")
    hint("Only the metadata area is read (≤ 2×hdr_size); keyslot areas and data are never touched.")
    p = _ask_path("Device or image path (e.g. /dev/nvme0n1p3, ./hdr.img)")
    if p is not None: _run_and_show([(p, "header")], Ctx(None), _safe_name(str(p)))

def module_dump() -> None:
    print_header("Audit luksDump text / LUKS2 JSON / clevis list / dmsetup table")
    hint("cryptsetup luksDump DEV > dump.txt   |   cryptsetup luksDump --dump-json-metadata DEV > meta.json")
    p = _ask_path("Export file")
    if p is None: return
    k = classify(p)
    if k is None:
        warn("Could not auto-detect the format.")
        ks = list(KINDS)
        for i, kk in enumerate(ks, 1): print(f"  {color('[' + str(i) + ']', C.GREEN)}  {KINDS[kk]}")
        ch = ask("Format", "2")
        try:
            k = ks[int(ch) - 1]
        except (ValueError, IndexError):
            err("Invalid choice.")
            return
    info("Detected: " + KINDS.get(k, k))
    _run_and_show([(p, k)], Ctx(None), _safe_name(str(p)))

def module_system_files() -> None:
    print_header("Audit /etc/crypttab + /etc/fstab")
    ct = ask("crypttab path", "/etc/crypttab")
    fs = ask("fstab path", "/etc/fstab")
    inputs: List[Tuple[Path, str]] = []
    for pth, kind in ((ct, "crypttab"), (fs, "fstab")):
        p = Path(pth).expanduser()
        if p.is_file(): inputs.append((p, kind))
        else: warn(kind + " not found: " + str(p))
    live = ct == "/etc/crypttab" and fs == "/etc/fstab"
    _run_and_show(inputs, Ctx(None, live=live), "system")

def module_root() -> None:
    print_header("Audit offline root (mounted image / chroot)")
    p = _ask_path("Root directory", must_dir=True)
    if p is None: return
    ctx = Ctx(str(p))
    found = spinner_run(lambda: discover(ctx), "discovering")
    for q, k in found: info(k.ljust(9) + " " + ctx.label(q))
    _run_and_show(found, ctx, _safe_name(str(p)))

def module_scan_local() -> None:
    print_header("Scan this host (read-only)")
    devs = confirm("Also read LUKS headers of crypttab devices (needs root)?", False)
    ctx = Ctx(None, live=True)
    found = spinner_run(lambda: discover(ctx, devices=devs), "discovering")
    for q, k in found: info(k.ljust(9) + " " + str(q))
    _run_and_show(found, ctx, "localhost")

def module_category_view() -> None:
    res = _LAST.get("result")
    if not res:
        warn("No audit in this session yet.")
        return
    keys = list(CATEGORIES)
    for i, k in enumerate(keys, 1):
        n = sum(1 for r in res["reports"] for f in r["findings"] if f["category"] == k)
        print(f"  {color('[' + str(i) + ']', C.GREEN)}  {CATEGORIES[k]:<44} {color(str(n), C.CYAN)}")
    ch = ask("Category")
    try:
        cat = keys[int(ch) - 1]
    except (ValueError, IndexError):
        err("Invalid choice.")
        return
    for r in res["reports"]:
        if any(f["category"] == cat for f in r["findings"]):
            print_header(r["target"])
            render_findings(r, verbose=True, categories=[cat])

def module_rules() -> None:
    print_header("Rule catalogue (" + str(len(RULES)) + " rules)")
    rows = []
    for rid in sorted(RULES):
        r = RULES[rid]
        rows.append([rid, sev_label(r["severity"]), r["category"], r["title"], r["cwe"], r["mitre"]])
    table(["ID", "Severity", "Cat", "Title", "CWE", "ATT&CK"], rows, max_col=56)

def module_explain() -> None:
    print_header("Explain rule")
    txt = explain_rule(ask("Rule ID (e.g. OLX-060 or 60)"))
    if not txt:
        err("Unknown rule.")
        return
    print()
    for ln in txt.splitlines(): print("  " + ln)

def module_demo() -> None:
    rc = run_demo(verbose=True)
    if rc: warn("Exit code would be " + str(rc))

def module_hardening_template() -> None:
    print_header("Hardened templates")
    keys = list(TEMPLATES)
    for i, k in enumerate(keys, 1): print(f"  {color('[' + str(i) + ']', C.GREEN)}  {k}")
    ch = ask("Template", "1")
    try:
        k = keys[int(ch) - 1]
    except (ValueError, IndexError):
        err("Invalid choice.")
        return
    print()
    print(color(TEMPLATES[k], C.GREEN))
    offer_save(TEMPLATES[k], "oluksx-" + k + ".txt")
    offer_clipboard(TEMPLATES[k])

def module_settings() -> None:
    while True:
        print_header("Settings")
        keys = list(_DEFAULT_CONFIG)
        for i, k in enumerate(keys, 1):
            print(f"  {color(f'[{i}]', C.GREEN)}  {k:<20} {color(str(CONFIG[k])[:60], C.CYAN)}")
        print(f"  {color('[R]', C.YELLOW)}  Reset defaults")
        print(f"  {color('[B]', C.RED)}  Back")
        ch = ask("Choose").upper()
        if ch in ("B", ""): return
        if ch == "R":
            CONFIG.clear(); CONFIG.update(_DEFAULT_CONFIG)
            save_config(CONFIG); ok("Defaults restored."); continue
        if not ch.isdigit() or not 1 <= int(ch) <= len(keys): err("Invalid choice."); continue
        k = keys[int(ch) - 1]
        cur = CONFIG[k]
        if isinstance(cur, bool):
            CONFIG[k] = not cur
            if k == "show_secrets" and CONFIG[k]:
                warn("UUIDs / token secrets will be printed in clear (volume keys stay redacted).")
        else:
            v = ask(f"New value for {k}", str(cur))
            try:
                if isinstance(cur, int):
                    nv: Any = int(v)
                    if not 1 <= nv <= 100000000: raise ValueError("value must be 1–100000000")
                elif k == "min_severity":
                    if v not in SEVERITIES: raise ValueError("one of " + ", ".join(SEVERITIES))
                    nv = v
                elif k == "fail_on":
                    if v not in SEVERITIES + ["none"]: raise ValueError("one of none, " + ", ".join(SEVERITIES[:5]))
                    nv = v
                else: nv = v
                CONFIG[k] = nv
            except ValueError as e:
                err(f"Invalid value: {e}"); continue
            if k == "save_dir":
                try:
                    Path(CONFIG[k]).expanduser().mkdir(parents=True, exist_ok=True)
                    ok(f"Save dir → {Path(CONFIG[k]).expanduser().resolve()}")
                except OSError as e:
                    err(f"Cannot create directory: {e}")
        if save_config(CONFIG): ok(f"{k} = {CONFIG[k]}")

def module_about() -> None:
    print_header("About OLuksX")
    print()
    info(f"Version : {__edition__}")
    info(f"Author  : {__author__}")
    info(f"Website : {__website__}")
    info(f"License : {__license__}")
    info(f"Config  : {_CONFIG_FILE}")
    info(f"Rules   : {len(RULES)}")
    print()
    section("Scoring model")
    for s in SEVERITIES[:4]: print(f"  │ {sev_label(s)} penalty {_SEV_PENALTY[s]}")
    print()
    hint("Offline & read-only: files and devices are opened O_RDONLY; nothing is written or decrypted.")
    hint("Only LUKS metadata is parsed — keyslot areas and the payload are never read.")
    hint("Volume keys found in dumps are always redacted; UUIDs/secrets masked unless show_secrets.")
    hint("Scope: at-rest encryption posture. Imaging/carving → ODisk/OCarve; crypto in code → OCrypt.")
    hint("Audit only systems you own or are authorised to assess.")

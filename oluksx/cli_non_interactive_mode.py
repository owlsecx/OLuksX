from __future__ import annotations

import argparse
import csv
import io
import json
import sys
from pathlib import Path
from typing import List, Optional, Tuple

from .identity_constants import __edition__, __website__
from .colour_design_system import no_color, set_no_color
from .config import CONFIG
from .context import Ctx
from .demo_selftest import run_demo
from .discovery import discover
from .exports import EXPORTERS, _md_esc
from .finding_model import SEVERITIES, sev_at_least
from .hardened_templates import TEMPLATES, explain_rule, template_text
from .orchestration import audit_targets, filter_min, worst_severity
from .rendering import render_result
from .rule_catalogue import RULES

# ═══════════════════════════════════════════════════════════════
# CLI MODE
# ═══════════════════════════════════════════════════════════════


_EPILOG = """examples:
  OLuksX --header /dev/nvme0n1p3                  read the LUKS header of a device (read-only, root)
  OLuksX --header hdr-backup.img                  audit a header backup / image file
  OLuksX --dump luksdump.txt --json-meta meta.json
  OLuksX --crypttab /etc/crypttab --fstab /etc/fstab
  OLuksX --clevis clevis-list.txt --dmsetup table.txt
  OLuksX --root /mnt/image                        discover & audit an offline tree
  OLuksX --scan --devices                         audit this host incl. crypttab device headers
  OLuksX FILE ...                                 auto-detect input type
  OLuksX --scan --sarif -o oluksx.sarif --min-severity medium --fail-on high
  OLuksX --list-rules --format md
  OLuksX --explain OLX-060
  OLuksX --template crypttab > crypttab.hardened
  OLuksX --demo                                   self-test (exit 3 if a detection is missed)

exit codes: 0 ok · 1 error · 2 --fail-on threshold reached · 3 demo self-test failed
"""

def _emit(text: str, out: Optional[str]) -> int:
    if out:
        try:
            p = Path(out).expanduser()
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text, encoding="utf-8")
            print(f"[+] written {p} ({p.stat().st_size} bytes)", file=sys.stderr)
        except OSError as e:
            print(f"[ERROR] cannot write {out}: {e}", file=sys.stderr)
            return 1
    else: print(text)
    return 0

def _list_rules_text(fmt: str) -> str:
    rules = [RULES[k] for k in sorted(RULES)]
    if fmt in ("json", "sarif"): return json.dumps(rules, indent=2)
    if fmt == "csv":
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow(["id", "severity", "category", "title", "cwe", "mitre", "remediation"])
        for r in rules:
            w.writerow([r["id"], r["severity"], r["category"], r["title"], r["cwe"], r["mitre"], r["remediation"]])
        return buf.getvalue()
    if fmt == "md":
        L = ["| ID | Severity | Category | Title | CWE | ATT&CK |", "|---|---|---|---|---|---|"]
        for r in rules:
            L.append("| " + " | ".join([r["id"], r["severity"], r["category"], _md_esc(r["title"]),
                                        r["cwe"], r["mitre"]]) + " |")
        return "\n".join(L)
    L = []
    for r in rules:
        L.append(r["id"].ljust(9) + r["severity"].upper().ljust(10) + r["category"].ljust(10) + r["title"] +
                 ("  [" + " ".join(x for x in (r["cwe"], r["mitre"]) if x) + "]" if r["cwe"] or r["mitre"] else ""))
    return "\n".join(L)

def _resolve_input(ctx: Ctx, c: str) -> Optional[Path]:
    p = ctx.real(c) if (ctx.root and c.startswith("/") and not Path(c).expanduser().exists()) else Path(c).expanduser()
    return p if (p.is_file() or p.is_block_device() or p.is_dir()) else None

def cli_main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="OLuksX", epilog=_EPILOG, formatter_class=argparse.RawDescriptionHelpFormatter,
        description="OLuksX — offline, read-only Linux disk-encryption configuration auditor")
    parser.add_argument("inputs", nargs="*", metavar="FILE", help="input files (type auto-detected)")
    parser.add_argument("--header", metavar="DEV/IMG", action="append", help="raw LUKS device or header image")
    parser.add_argument("--dump", metavar="FILE", action="append", help="`cryptsetup luksDump` text output")
    parser.add_argument("--json-meta", metavar="FILE", action="append",
                        help="`cryptsetup luksDump --dump-json-metadata` output")
    parser.add_argument("--crypttab", metavar="FILE", action="append", help="crypttab file")
    parser.add_argument("--fstab", metavar="FILE", action="append", help="fstab file")
    parser.add_argument("--clevis", metavar="FILE", action="append", help="`clevis luks list` output")
    parser.add_argument("--dmsetup", metavar="FILE", action="append", help="`dmsetup table` output")
    parser.add_argument("-r", "--root", metavar="DIR", help="offline filesystem root; discover & resolve paths inside it")
    parser.add_argument("--scan", action="store_true", help="audit this host's crypttab/fstab/keyfiles (read-only)")
    parser.add_argument("--devices", action="store_true", help="with --scan: also read LUKS headers of crypttab devices")
    parser.add_argument("--min-severity", choices=SEVERITIES, help="hide findings below this level")
    parser.add_argument("--fail-on", choices=["none"] + SEVERITIES[:5],
                        help="exit 2 if any finding is at/above this severity")
    parser.add_argument("-f", "--format", choices=list(EXPORTERS), help="report format")
    parser.add_argument("--json", action="store_true", help="shortcut for --format json")
    parser.add_argument("--sarif", action="store_true", help="shortcut for --format sarif")
    parser.add_argument("--md", action="store_true", help="shortcut for --format md")
    parser.add_argument("--csv", action="store_true", help="shortcut for --format csv")
    parser.add_argument("-o", "--output", help="write report to file")
    parser.add_argument("--no-perms", action="store_true", help="skip file permission checks")
    parser.add_argument("--no-checksum", action="store_true", help="skip LUKS2 header checksum verification")
    parser.add_argument("--show-secrets", action="store_true", help="do not mask UUIDs / token secrets (keys stay redacted)")
    parser.add_argument("--list-rules", action="store_true", help="print the rule catalogue")
    parser.add_argument("--explain", metavar="RULE", help="explain one rule (e.g. OLX-060)")
    parser.add_argument("--template", nargs="?", const="all", choices=["all"] + list(TEMPLATES),
                        help="print a hardened template")
    parser.add_argument("--demo", action="store_true", help="run the built-in self-test")
    parser.add_argument("-q", "--quiet", action="store_true", help="compact output (no refs / fixes)")
    parser.add_argument("--no-color", action="store_true", help="disable ANSI colours")
    parser.add_argument("--version", action="version",
                        version=f"OLuksX {__edition__} ({__website__})")
    args = parser.parse_args(argv)

    if args.no_color: set_no_color(True)
    if args.no_perms: CONFIG["check_perms"] = False
    if args.no_checksum: CONFIG["verify_checksum"] = False
    if args.show_secrets: CONFIG["show_secrets"] = True
    fmt = ("json" if args.json else "sarif" if args.sarif else "md" if args.md else
           "csv" if args.csv else (args.format or "txt"))

    if args.list_rules: return _emit(_list_rules_text(fmt), args.output)
    if args.explain:
        txt = explain_rule(args.explain)
        if not txt:
            print(f"[ERROR] unknown rule: {args.explain}", file=sys.stderr)
            return 1
        return _emit(txt, args.output)
    if args.template: return _emit(template_text(args.template), args.output)
    if args.demo: return run_demo(verbose=not args.quiet)

    if args.root and not Path(args.root).expanduser().is_dir():
        print(f"[ERROR] --root is not a directory: {args.root}", file=sys.stderr)
        return 1
    ctx = Ctx(args.root, live=args.scan and not args.root)
    inputs: List[Tuple[Path, str]] = []
    for kind, vals in (("header", args.header), ("dump", args.dump), ("json", args.json_meta),
                       ("crypttab", args.crypttab), ("fstab", args.fstab), ("clevis", args.clevis),
                       ("dmsetup", args.dmsetup), ("auto", args.inputs)):
        for c in vals or []:
            p = _resolve_input(ctx, c)
            if p is None:
                print(f"[ERROR] not found: {c}", file=sys.stderr)
                return 1
            if p.is_dir():
                print(f"[ERROR] {c} is a directory (use --root)", file=sys.stderr)
                return 1
            inputs.append((p, kind))
    if args.root or args.scan:
        found = discover(ctx, devices=args.devices)
        inputs.extend(found)
        if not found: print("[!] nothing discovered under " + str(ctx.root or "/"), file=sys.stderr)
    if not inputs and not (args.root or args.scan):
        parser.print_help()
        return 0

    result = audit_targets(inputs, ctx)
    min_sev = args.min_severity or CONFIG.get("min_severity", "info")
    shown = filter_min(result, min_sev)

    rc = 0
    if fmt != "txt" or args.output: rc = _emit(EXPORTERS[fmt][0](shown), args.output)
    else: render_result(shown, verbose=not args.quiet)
    fail_on = args.fail_on or CONFIG.get("fail_on", "none")
    if fail_on and fail_on != "none":
        ws = worst_severity(result)
        if sev_at_least(ws, fail_on) and ws != "pass":
            print(f"[FAIL] worst severity '{ws}' ≥ --fail-on '{fail_on}'", file=sys.stderr)
            return 2
    return rc

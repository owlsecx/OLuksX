from __future__ import annotations

import sys
import time

from .identity_constants import __website__
from .banner import banner
from .colour_design_system import C, clear, color, no_color, pause, terminal_width
from .interactive_modules import module_about, module_category_view, module_demo, module_dump, module_explain, module_hardening_template, module_header, module_root, module_rules, module_scan_local, module_settings, module_system_files
from .ui_primitives import err, warn

# ═══════════════════════════════════════════════════════════════
# MENU
# ═══════════════════════════════════════════════════════════════


_MENU_ITEMS = [
    ("1",  C.GREEN,   "Audit LUKS Header",    "raw device / image (read-only struct parse)"),
    ("2",  C.GREEN,   "Audit Export File",    "luksDump / JSON / clevis list / dmsetup"),
    ("3",  C.GREEN,   "Audit crypttab+fstab", "swap, /tmp, keyfiles, layout"),
    ("4",  C.GREEN,   "Audit Offline Root",   "discover & audit a mounted tree"),
    ("5",  C.GREEN,   "Scan This Host",       "local config (+ optional headers)"),
    ("6",  C.CYAN,    "Category View",        "re-show last findings by category"),
    ("7",  C.MAGENTA, "Hardened Templates",   "crypttab, fstab, cryptsetup, enroll"),
    ("R",  C.MAGENTA, "Rule Catalogue",       "IDs, severity, CWE, ATT&CK"),
    ("E",  C.MAGENTA, "Explain Rule",         "details & remediation for one rule"),
    ("D",  C.BLUE,    "Self-Test Demo",       "synthetic LUKS1/LUKS2 images"),
    ("S",  C.YELLOW,  "Settings",             "thresholds, masking, save dir ..."),
    ("A",  C.YELLOW,  "About",                "version & scoring model"),
    ("X",  C.RED,     "Exit",                 ""),
]

_DISPATCH = {
    "1": module_header,
    "2": module_dump,
    "3": module_system_files,
    "4": module_root,
    "5": module_scan_local,
    "6": module_category_view,
    "7": module_hardening_template,
    "R": module_rules,
    "E": module_explain,
    "D": module_demo,
    "S": module_settings,
    "A": module_about,
}

def main_menu() -> None:
    while True:
        clear(); banner()
        for key, clr, label, desc in _MENU_ITEMS:
            desc_s = color(f"─ {desc}", C.DIM) if desc else ""
            print(f"  {color('['+key+']', clr):<{14 if no_color() else 23}}{color(f'{label:<20}', C.WHITE)} {desc_s}")
        print()
        print(color("─" * min(terminal_width(), 70), C.CYAN))
        try:
            choice = input(color("[»] Select option: ", C.YELLOW)).strip().upper()
        except EOFError:
            print(color(f"\n  [✔] Goodbye! — {__website__}\n", C.GREEN))
            sys.exit(0)
        if choice == "X":
            print(color(f"\n  [✔] Goodbye! — {__website__}\n", C.GREEN))
            sys.exit(0)
        fn = _DISPATCH.get(choice)
        if fn:
            clear()
            try:
                fn()
            except KeyboardInterrupt:
                warn("Operation cancelled.")
            except EOFError:
                print()
            try:
                pause()
            except EOFError:
                print()
                sys.exit(0)
        else:
            err(f"Unknown option '{choice}'.")
            time.sleep(1)

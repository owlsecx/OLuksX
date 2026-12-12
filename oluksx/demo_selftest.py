from __future__ import annotations

import base64
import hashlib
import json
import os
import shutil
import struct
import tempfile
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .audit_scoring import grade_color
from .colour_design_system import C, color
from .context import Ctx
from .discovery import discover
from .exports import report_to_csv, report_to_json, report_to_sarif, report_to_txt
from .luks_parser import LUKS1_HDR_FMT, LUKS1_KS_ACTIVE, LUKS1_KS_FMT, LUKS1_KS_INACTIVE, LUKS2_BIN_FMT, LUKS2_BIN_SIZE, LUKS2_MAGIC2, LUKS_MAGIC, luks2_checksum
from .orchestration import audit_targets
from .rendering import render_result, render_score
from .ui_primitives import err, info, ok, print_header, table

# ═══════════════════════════════════════════════════════════════
# SELF-TEST DEMO  (synthetic LUKS1 / LUKS2 header images)
# ═══════════════════════════════════════════════════════════════


_DEMO_KEY_HEX = "00112233445566778899aabbccddeeff" * 2

def _fake_b64(n: int, seed: str) -> str:
    """Deterministic placeholder bytes (NOT key material) for demo salts/digests."""
    return base64.b64encode(hashlib.sha256(seed.encode()).digest() * (n // 32 + 1))[:n].decode()

def build_luks1_image(path: Path, cipher: str, mode: str, hspec: str, key_bytes: int,
                      slot_iters: List[Optional[int]], mk_iter: int = 1000) -> None:
    hdr = struct.pack(LUKS1_HDR_FMT, LUKS_MAGIC, 1, cipher.encode(), mode.encode(), hspec.encode(),
                      4096, key_bytes, b"\x00" * 20, b"\x11" * 32, mk_iter,
                      b"0a1b2c3d-1111-4222-8333-444455556666")
    slots = b""
    for i in range(8):
        it = slot_iters[i] if i < len(slot_iters) else None
        if it is None: slots += struct.pack(LUKS1_KS_FMT, LUKS1_KS_INACTIVE, 0, b"\x00" * 32, 8 + i * 512, 4000)
        else: slots += struct.pack(LUKS1_KS_FMT, LUKS1_KS_ACTIVE, it, b"\x22" * 32, 8 + i * 512, 4000)
    data = hdr + slots
    data += b"\x00" * (4096 - len(data))
    path.write_bytes(data)

def _luks2_bin(meta: Dict[str, Any], hdr_size: int, seqid: int, primary: bool, uuid: str) -> bytes:
    js = json.dumps(meta, separators=(",", ":")).encode()
    jarea = js + b"\x00" * (hdr_size - LUKS2_BIN_SIZE - len(js))
    magic = LUKS_MAGIC if primary else LUKS2_MAGIC2
    off = 0 if primary else hdr_size
    b = struct.pack(LUKS2_BIN_FMT, magic, 2, hdr_size, seqid, b"demo", b"sha256", b"\x33" * 64,
                    uuid.encode(), b"", off, b"\x00" * 184, b"\x00" * 64)
    b += b"\x00" * (LUKS2_BIN_SIZE - len(b))
    full = b + jarea
    csum = luks2_checksum(full, 0, hdr_size)
    return full[:448] + csum + b"\x00" * 32 + full[512:]

def build_luks2_image(path: Path, meta: Dict[str, Any], hdr_size: int = 16384, seqid: int = 5,
                      tamper: bool = False, no_secondary: bool = False) -> None:
    uuid = "9f8e7d6c-aaaa-4bbb-8ccc-ddddeeeeffff"
    prim = bytearray(_luks2_bin(meta, hdr_size, seqid, True, uuid))
    sec = _luks2_bin(meta, hdr_size, seqid, False, uuid) if not no_secondary else b"\x00" * hdr_size
    if tamper:
        i = prim.index(b'"iterations":') + 13
        prim[i] = ord("9") if prim[i] != ord("9") else ord("8")
    path.write_bytes(bytes(prim) + sec + b"\x00" * 8192)

def _clevis_jwe(cfg: Dict[str, Any]) -> Dict[str, Any]:
    prot = base64.urlsafe_b64encode(json.dumps({"alg": "ECDH-ES", "enc": "A256GCM", "clevis": cfg}).encode())
    return {"protected": prot.decode().rstrip("="), "ciphertext": "", "iv": "", "tag": ""}

def _ks(kdf: Dict[str, Any], key_size: int = 64, area_enc: str = "aes-xts-plain64",
        priority: Optional[int] = None) -> Dict[str, Any]:
    d: Dict[str, Any] = {"type": "luks2", "key_size": key_size,
                         "af": {"type": "luks1", "stripes": 4000, "hash": "sha256"},
                         "area": {"type": "raw", "offset": "32768", "size": "258048",
                                  "encryption": area_enc, "key_size": 64}, "kdf": dict(kdf)}
    d["kdf"]["salt"] = _fake_b64(44, json.dumps(kdf))
    if priority is not None: d["priority"] = priority
    return d

def demo_meta_weak() -> Dict[str, Any]:
    return {
        "keyslots": {
            "0": _ks({"type": "pbkdf2", "hash": "sha256", "iterations": 50000}, key_size=32),
            "1": _ks({"type": "argon2i", "time": 1, "memory": 65536, "cpus": 1}, key_size=32),
            "2": _ks({"type": "argon2id", "time": 4, "memory": 1048576, "cpus": 4}, key_size=32),
            "3": _ks({"type": "argon2id", "time": 4, "memory": 1048576, "cpus": 4}, key_size=32),
            "4": _ks({"type": "argon2id", "time": 4, "memory": 524288, "cpus": 4}, key_size=32,
                     area_enc="aes-cbc-plain64", priority=2),
        },
        "tokens": {
            "0": {"type": "systemd-tpm2", "keyslots": ["4"], "tpm2-blob": _fake_b64(64, "blob"),
                  "tpm2-pcrs": [7], "tpm2-pcr-bank": "sha1", "tpm2-primary-alg": "ecc",
                  "tpm2-policy-hash": "ab" * 32, "tpm2-pin": False},
            "1": {"type": "systemd-fido2", "keyslots": ["2"], "fido2-credential": _fake_b64(64, "c"),
                  "fido2-salt": _fake_b64(44, "s"), "fido2-rp": "io.systemd.cryptsetup",
                  "fido2-clientPin-required": False, "fido2-up-required": False, "fido2-uv-required": False},
            "2": {"type": "clevis", "keyslots": ["1"],
                  "jwe": _clevis_jwe({"pin": "tang", "tang": {"url": "http://tang.lab.local"}})},
            "3": {"type": "custom-unlock", "keyslots": ["9"], "passphrase": "Summer2026!"},
        },
        "segments": {"0": {"type": "crypt", "offset": "16777216", "size": "dynamic", "iv_tweak": "0",
                           "encryption": "aes-xts-plain64", "sector_size": 512}},
        "digests": {"0": {"type": "pbkdf2", "keyslots": ["0", "1", "2", "4"], "segments": ["0"],
                          "hash": "sha256", "iterations": 500, "salt": _fake_b64(44, "d"),
                          "digest": _fake_b64(44, "dg")}},
        "config": {"json_size": "12288", "keyslots_size": "16744448", "flags": ["allow-discards"]},
    }

def demo_meta_hardened() -> Dict[str, Any]:
    return {
        "keyslots": {
            "0": _ks({"type": "argon2id", "time": 6, "memory": 1048576, "cpus": 4}),
            "1": _ks({"type": "argon2id", "time": 6, "memory": 1048576, "cpus": 4}),
            "2": _ks({"type": "argon2id", "time": 6, "memory": 1048576, "cpus": 4}),
        },
        "tokens": {
            "0": {"type": "systemd-tpm2", "keyslots": ["1"], "tpm2-blob": _fake_b64(64, "b2"),
                  "tpm2-pcrs": [0, 2, 7], "tpm2-pcr-bank": "sha256", "tpm2-primary-alg": "ecc",
                  "tpm2-policy-hash": "cd" * 32, "tpm2-pin": True, "tpm2_srk": _fake_b64(40, "srk")},
            "1": {"type": "systemd-recovery", "keyslots": ["2"]},
        },
        "segments": {"0": {"type": "crypt", "offset": "16777216", "size": "dynamic", "iv_tweak": "0",
                           "encryption": "aes-xts-plain64", "sector_size": 4096,
                           "integrity": {"type": "hmac(sha256)", "journal_encryption": "none",
                                         "journal_integrity": "none"}}},
        "digests": {"0": {"type": "pbkdf2", "keyslots": ["0", "1", "2"], "segments": ["0"], "hash": "sha256",
                          "iterations": 150000, "salt": _fake_b64(44, "d2"), "digest": _fake_b64(44, "dg2")}},
        "config": {"json_size": "61440", "keyslots_size": "16744448"},
    }

_DEMO_DUMP_LUKS2 = """LUKS header information
Version:       \t2
Epoch:         \t7
Metadata area: \t16384 [bytes]
Keyslots area: \t16744448 [bytes]
UUID:          \t5c2a1e44-1234-4abc-9def-001122334455
Label:         \t(no label)
Subsystem:     \t(no subsystem)
Flags:       \t(no flags)

Data segments:
  0: crypt
\toffset: 16777216 [bytes]
\tlength: (whole device)
\tcipher: aes-cbc-essiv:sha256
\tsector: 512 [bytes]

Keyslots:
  0: luks2
\tKey:        256 bits
\tPriority:   normal
\tCipher:     aes-cbc-essiv:sha256
\tCipher key: 256 bits
\tPBKDF:      pbkdf2
\tHash:       sha1
\tIterations: 80000
\tSalt:       aa bb cc dd ee ff 00 11 22 33 44 55 66 77 88 99
\tAF stripes: 4000
\tAF hash:    sha1
\tArea offset:32768 [bytes]
\tArea length:131072 [bytes]
\tDigest ID:  0
Tokens:
  0: systemd-fido2
\tfido2-credential:
\t            01 02 03 04 05 06 07 08
\tfido2-salt: 0a 0b 0c 0d
\tfido2-rp:   io.systemd.cryptsetup
\tfido2-clientPin-required:
\t            false
\tfido2-up-required:
\t            true
\tfido2-uv-required:
\t            false
\tKeyslot:    0
Digests:
  0: pbkdf2
\tHash:       sha1
\tIterations: 800
\tSalt:       00 11 22 33
\tDigest:     44 55 66 77
MK dump:\t""" + " ".join(_DEMO_KEY_HEX[i:i + 2] for i in range(0, 32, 2)) + "\n"

_DEMO_DUMP_LUKS1 = """LUKS header information for /dev/sdc1

Version:       \t1
Cipher name:   \taes
Cipher mode:   \tcbc-plain
Hash spec:     \tsha1
Payload offset:\t4096
MK bits:       \t128
MK digest:     \t00 11 22 33 44 55 66 77 88 99 aa bb cc dd ee ff 00 11 22 33
MK salt:       \t00 11 22 33 44 55 66 77 88 99 aa bb cc dd ee ff
MK iterations: \t500
UUID:          \t11111111-2222-4333-8444-555566667777

Key Slot 0: ENABLED
\tIterations:         \t20000
\tSalt:               \t00 11 22 33 44 55 66 77 88 99 aa bb cc dd ee ff
\tKey material offset:\t8
\tAF stripes:         \t4000
""" + "".join("Key Slot " + str(i) + ": DISABLED\n" for i in range(1, 8))

_DEMO_CLEVIS = """1: sss '{"t":1,"pins":{"tang":[{"url":"http://tang1.lan"},{"url":"https://tang2.lan","thp":"x1"}],"tpm2":{"pcr_bank":"sha256"}}}'
2: tang '{"url":"http://tang3.lan"}'
"""

_DEMO_DMSETUP = ("cryptold: 0 2097152 crypt aes-cbc-plain " + _DEMO_KEY_HEX + " 0 8:17 0 1 allow_discards\n"
                 "cryptnew: 0 2097152 crypt aes-xts-plain64 :64:logon:cryptsetup:5c2a1e44-d0 0 8:33 32768 "
                 "2 integrity:32:aead sector_size:4096\n")

_DEMO_WEAK_CRYPTTAB = """# weak demo crypttab
cryptdata   /dev/sdb1                         /boot/keys/data.key   luks,discard
cryptswap   /dev/sda3                         /etc/swap.key         swap
legacy      UUID=0b1c2d3e-0000-4000-8000-123456789abc  none    plain,tries=0,password-echo=yes
cryptarch   /dev/sdc1                         S3cretPassw0rd        defaults
broken
"""

_DEMO_WEAK_FSTAB = """# weak demo fstab
/dev/sda2               /         ext4  defaults  0 1
/dev/mapper/cryptdata   /home     ext4  defaults,discard  0 2
/dev/sda1               /boot     ext4  defaults  0 2
/dev/sda4               none      swap  sw        0 0
/dev/sda5               /tmp      ext4  defaults  0 2
/dev/sda6               /srv      xfs   defaults  0 2
"""

_DEMO_GOOD_CRYPTTAB = """cryptroot  UUID=5c2a1e44-1234-4abc-9def-001122334455  none  luks,tpm2-device=auto
cryptswap  /dev/disk/by-partlabel/swap  /dev/urandom  swap,cipher=aes-xts-plain64,size=512,sector-size=4096
"""

_DEMO_GOOD_FSTAB = """/dev/mapper/cryptroot  /          ext4   defaults                       0 1
UUID=1a2b3c4d-0000-4000-8000-0000aaaabbbb  /boot  ext4  defaults,nodev,nosuid  0 2
/dev/mapper/cryptswap  none       swap   sw                             0 0
tmpfs                  /tmp       tmpfs  defaults,nosuid,nodev,noexec   0 0
"""

def _demo_write(p: Path, data: Any, mode: int = 0o600) -> Path:
    p.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(data, bytes): p.write_bytes(data)
    else: p.write_text(data, encoding="utf-8")
    os.chmod(p, mode)
    return p

def _demo_build(tmp: Path) -> Dict[str, Any]:
    weak = tmp / "weak"
    good = tmp / "good"
    l1 = weak / "luks1-weak.img"
    l1.parent.mkdir(parents=True, exist_ok=True)
    build_luks1_image(l1, "aes", "cbc-essiv:sha256", "sha1", 32,
                      [50000, 60000, 70000, 80000, 90000, 2000000, None, None], mk_iter=400)
    l2 = weak / "luks2-weak.img"
    build_luks2_image(l2, demo_meta_weak(), seqid=4242)
    l2t = weak / "luks2-tampered.img"
    build_luks2_image(l2t, demo_meta_hardened(), tamper=True, no_secondary=True)
    for p in (l1, l2, l2t): os.chmod(p, 0o600)
    d2 = _demo_write(weak / "luksdump-luks2.txt", _DEMO_DUMP_LUKS2, 0o644)
    d1 = _demo_write(weak / "luksdump-luks1.txt", _DEMO_DUMP_LUKS1)
    cl = _demo_write(weak / "clevis-list.txt", _DEMO_CLEVIS)
    dm = _demo_write(weak / "dmsetup-table.txt", _DEMO_DMSETUP)
    wr = weak / "root"
    _demo_write(wr / "etc/crypttab", _DEMO_WEAK_CRYPTTAB, 0o666)
    _demo_write(wr / "etc/fstab", _DEMO_WEAK_FSTAB, 0o644)
    _demo_write(wr / "boot/keys/data.key", "short-key\n", 0o644)
    _demo_write(wr / "etc/swap.key", os.urandom(64), 0o640)
    _demo_write(wr / "etc/cryptsetup-initramfs/conf-hook", 'KEYFILE_PATTERN="/etc/keys/*.key"\n', 0o644)
    _demo_write(wr / "etc/initramfs-tools/initramfs.conf", "MODULES=most\nUMASK=0022\n", 0o644)
    _demo_write(wr / "boot/initrd.img-6.1.0-demo", b"\x1f\x8b\x08\x00demo", 0o644)
    hb = wr / "root/luks-header-backup.img"
    hb.parent.mkdir(parents=True, exist_ok=True)
    build_luks2_image(hb, demo_meta_hardened())
    os.chmod(hb, 0o644)
    g2 = good / "luks2-hardened.img"
    g2.parent.mkdir(parents=True, exist_ok=True)
    build_luks2_image(g2, demo_meta_hardened())
    os.chmod(g2, 0o600)
    gr = good / "root"
    _demo_write(gr / "etc/crypttab", _DEMO_GOOD_CRYPTTAB, 0o644)
    _demo_write(gr / "etc/fstab", _DEMO_GOOD_FSTAB, 0o644)
    gb = gr / "root/luks-header-backup.img"
    gb.parent.mkdir(parents=True, exist_ok=True)
    build_luks2_image(gb, demo_meta_hardened())
    os.chmod(gb, 0o400)
    return {"l1": l1, "l2": l2, "l2t": l2t, "d1": d1, "d2": d2, "cl": cl, "dm": dm, "wr": wr,
            "g2": g2, "gr": gr}

_DEMO_EXPECT: List[Tuple[str, List[str]]] = [
    ("l1",  ["OLX-001", "OLX-011", "OLX-018", "OLX-031", "OLX-051", "OLX-019", "OLX-132"]),
    ("l2",  ["OLX-010", "OLX-011", "OLX-014", "OLX-013", "OLX-015", "OLX-016", "OLX-017", "OLX-020",
             "OLX-033", "OLX-038", "OLX-041", "OLX-050", "OLX-052", "OLX-056", "OLX-060", "OLX-061",
             "OLX-063", "OLX-065", "OLX-070", "OLX-071", "OLX-072", "OLX-074", "OLX-075", "OLX-080",
             "OLX-081", "OLX-084", "OLX-008", "OLX-019", "OLX-132", "OLX-135", "OLX-007"]),
    ("l2t", ["OLX-002", "OLX-003"]),
    ("d2",  ["OLX-010", "OLX-011", "OLX-018", "OLX-031", "OLX-071", "OLX-072", "OLX-140",
             "OLX-141", "OLX-055", "OLX-019"]),
    ("d1",  ["OLX-001", "OLX-011", "OLX-030", "OLX-034", "OLX-018", "OLX-019"]),
    ("cl",  ["OLX-080", "OLX-081", "OLX-082", "OLX-083", "OLX-085"]),
    ("dm",  ["OLX-140", "OLX-030", "OLX-091", "OLX-134", "OLX-132"]),
    ("wr",  ["OLX-099", "OLX-091", "OLX-092", "OLX-093", "OLX-095", "OLX-096", "OLX-097", "OLX-111",
             "OLX-142", "OLX-123", "OLX-120", "OLX-125", "OLX-090", "OLX-121", "OLX-110", "OLX-113",
             "OLX-112", "OLX-119", "OLX-116", "OLX-127", "OLX-128", "OLX-131", "OLX-152"]),
]

def run_demo(verbose: bool = True) -> int:
    print_header("OLuksX self-test — synthetic LUKS1/LUKS2 images, dumps, crypttab/fstab")
    missed: List[str] = []
    tmp = Path(tempfile.mkdtemp(prefix="oluksx-demo-"))
    try:
        paths = _demo_build(tmp)
        info("Synthetic artefacts in " + str(tmp) + " (deleted afterwards)")
        kinds = {"l1": "header", "l2": "header", "l2t": "header", "d1": "dump", "d2": "dump",
                 "cl": "clevis", "dm": "dmsetup"}
        rows = []
        for key, expect in _DEMO_EXPECT:
            if key == "wr":
                ctx = Ctx(str(paths["wr"]))
                res = audit_targets(discover(ctx), ctx)
            else: res = audit_targets([(paths[key], kinds[key])], Ctx(None), system=False)
            got = {f["rule"] for r in res["reports"] for f in r["findings"]}
            miss = [e for e in expect if e not in got]
            missed.extend(key + ":" + m for m in miss)
            rows.append([key, str(len(expect) - len(miss)) + "/" + str(len(expect)),
                         color(res["overall"]["grade"], grade_color(res["overall"]["grade"])),
                         color("OK", C.GREEN) if not miss else color("MISSED " + ",".join(miss), C.RED)])
            blob = report_to_json(res) + report_to_txt(res) + report_to_csv(res) + report_to_sarif(res)
            if _DEMO_KEY_HEX in blob or "Summer2026!" in blob or "S3cretPassw0rd" in blob:
                missed.append(key + ":secret-leak-in-export")
            if verbose and key in ("l2", "wr"): render_result(res, verbose=False)
        ctx = Ctx(str(paths["gr"]))
        good = audit_targets(discover(ctx) + [(paths["g2"], "header")], ctx)
        bad = [f["rule"] + "@" + r["target"] for r in good["reports"] for f in r["findings"]
               if f["severity"] in ("critical", "high", "medium")]
        if bad: missed.append("hardened:false-positive " + ",".join(bad))
        if good["overall"]["grade"] not in ("A+", "A"): missed.append("hardened:grade " + good["overall"]["grade"])
        rows.append(["hardened", "no ≥medium", color(good["overall"]["grade"], grade_color(good["overall"]["grade"])),
                     color("OK", C.GREEN) if not bad else color("FP " + ",".join(bad), C.RED)])
        print()
        table(["Scenario", "Detected", "Grade", "Result"], rows, max_col=70)
        if verbose: render_score(good["overall"], "Hardened")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    print()
    if missed:
        err("Self-test FAILED: " + ", ".join(missed))
        return 3
    ok("Self-test passed — all expected detections fired, hardened set clean, secrets masked.")
    return 0

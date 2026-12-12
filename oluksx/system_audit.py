from __future__ import annotations

import os
import re
import stat
from pathlib import Path
from typing import Any, Dict, List, Optional, Set

from .cipher_analysis import analyze_cipher
from .config import CONFIG
from .context import Ctx, safe_stat
from .luks_parser import is_luks_image
from .luks_volume_audit import _safe_run
from .masking_helpers import _int, _mode_str, mask_secret, mask_uuid
from .rule_catalogue import finding

# ═══════════════════════════════════════════════════════════════
# SYSTEM AUDIT — crypttab / fstab / keyfiles / backups / initramfs
# ═══════════════════════════════════════════════════════════════


_KNAME_RE = re.compile(r"^/dev/(sd[a-z]+|hd[a-z]+|vd[a-z]+|xvd[a-z]+|nvme\d+n\d+|mmcblk\d+)(p?\d+)?$")
_RANDOM_KEYS = ("/dev/urandom", "/dev/random", "/dev/hw_random")
_NO_KEY = ("none", "-", "")

def _pok(p: Any, what: str) -> bool:
    """Path.is_dir/is_file/exists that never raises (Python 3.11 raises on EACCES)."""
    try:
        return bool(getattr(Path(p), what)())
    except OSError:
        return False

def disk_of(dev: str) -> str:
    m = _KNAME_RE.match(dev)
    return m.group(1) if m else ""

def _live_dm_is_crypt(dm: str, depth: int = 0) -> Optional[bool]:
    """Walk /sys/block/dm-N(/slaves) — read-only — to see whether a CRYPT target is underneath."""
    if depth > 6: return None
    base = Path("/sys/block") / dm
    try:
        uid = (base / "dm" / "uuid").read_text().strip()
    except OSError:
        return None
    if uid.startswith("CRYPT-"): return True
    try:
        slaves = [p.name for p in (base / "slaves").iterdir()]
    except OSError:
        return None
    for s in slaves:
        if s.startswith("dm-"):
            r = _live_dm_is_crypt(s, depth + 1)
            if r: return True
    return False

def _live_resolve(src: str) -> Optional[bool]:
    m = re.match(r"^(UUID|PARTUUID|LABEL|PARTLABEL)=(.+)$", src)
    if m: p = Path("/dev/disk/by-" + m.group(1).lower()) / m.group(2).strip('"')
    else: p = Path(src)
    try:
        real = os.path.realpath(str(p))
    except OSError:
        return None
    name = os.path.basename(real)
    if name.startswith("dm-"): return _live_dm_is_crypt(name)
    if os.path.exists(real) and (name.startswith(("sd", "nvme", "vd", "hd", "mmcblk", "xvd"))): return False
    return None

class SystemModel:
    def __init__(self, ctx: Ctx) -> None:
        self.ctx = ctx
        self.crypttab: List[Dict[str, Any]] = []
        self.crypttab_file = ""
        self.fstab: List[Dict[str, Any]] = []
        self.fstab_file = ""
        self.volumes: List[Dict[str, Any]] = []
        self.clevis: List[Dict[str, Any]] = []

    def mapper_names(self) -> Set[str]:
        return {e["name"] for e in self.crypttab}

    def enc_status(self, src: str) -> str:
        """'yes' | 'lvm' (assumed encrypted LVM) | 'no' | 'unknown'."""
        names = self.mapper_names()
        s = src.strip()
        if s.startswith("/dev/mapper/"):
            n = s[len("/dev/mapper/"):]
            if n in names: return "yes"
            if self.ctx.live:
                r = _live_resolve(s)
                if r is not None: return "yes" if r else "no"
            return "lvm" if any("luks" in e["options"] or e["key"] in _NO_KEY for e in self.crypttab) else "unknown"
        if s.startswith("/dev/dm-"):
            if self.ctx.live:
                r = _live_resolve(s)
                if r is not None: return "yes" if r else "no"
            return "unknown"
        if re.match(r"^/dev/[^/]+/[^/]+$", s) and not s.startswith(("/dev/disk/", "/dev/md/")):
            return "lvm" if self.crypttab else "no"
        if s in ("tmpfs", "none", "zram", "proc", "sysfs") or s.startswith("/dev/zram"): return "ram"
        if self.ctx.live:
            r = _live_resolve(s)
            if r is not None: return "yes" if r else "no"
        if _KNAME_RE.match(s) or s.startswith(("PARTUUID=", "PARTLABEL=", "/dev/disk/by-part")): return "no"
        if s.startswith(("UUID=", "LABEL=", "/dev/disk/by-uuid", "/dev/disk/by-label")):
            return "unknown" if self.crypttab else "no"
        return "unknown"

    def mount_for(self, path: str) -> Optional[Dict[str, Any]]:
        best = None
        for e in self.fstab:
            m = e["mount"].rstrip("/") or "/"
            if path == m or path.startswith(m.rstrip("/") + "/") or m == "/":
                if best is None or len(m) > len(best["mount"]): best = e
        return best

def audit_keyfile(sm: SystemModel, path: str, ent: Dict[str, Any], file: str) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    line = ent.get("line", 0) if ent else 0
    kp = path.split(":", 1)[0] if not path.startswith("/dev/") or ":" not in path else path
    if ":" in path and not path.startswith("/dev/"):
        out.append(finding("OLX-129", "keyfile " + path + " read from separate device", file, line))
        return out
    if kp.startswith("/dev/"):
        if kp in _RANDOM_KEYS: return out
        d1, d2 = disk_of(kp), disk_of(ent.get("source", "") if ent else "")
        if d1 and d2 and d1 == d2:
            out.append(finding("OLX-100", "key device " + kp + " and volume " + ent["source"] + " on /dev/" + d1,
                               file, line))
        else: out.append(finding("OLX-129", "key read from device " + kp, file, line))
        return out
    if kp.startswith(("/boot/", "/efi/", "/boot/efi/")): out.append(finding("OLX-123", "keyfile " + kp, file, line))
    else:
        m = sm.mount_for(kp)
        if m is not None and m["mount"] not in ("/boot", "/boot/efi", "/efi"):
            st = sm.enc_status(m["source"])
            if st == "no":
                out.append(finding("OLX-090", "keyfile " + kp + " on " + m["mount"] + " (" + mask_uuid(m["source"]) +
                                   ", not encrypted)", file, line))
        elif m is not None: out.append(finding("OLX-123", "keyfile " + kp + " under " + m["mount"], file, line))
    if not CONFIG.get("check_perms", True): return out
    if sm.ctx.root is None and not sm.ctx.live: return out
    real = sm.ctx.real(kp)
    st = safe_stat(real)
    if st is None:
        out.append(finding("OLX-124", "keyfile " + kp + " not present", file, line))
        return out
    mode = st.st_mode
    if mode & stat.S_IROTH: out.append(finding("OLX-120", "keyfile " + kp + " mode " + _mode_str(mode), file, line))
    elif mode & stat.S_IRGRP: out.append(finding("OLX-121", "keyfile " + kp + " mode " + _mode_str(mode), file, line))
    if st.st_uid != 0 and sm.ctx.live:
        out.append(finding("OLX-122", "keyfile " + kp + " uid=" + str(st.st_uid), file, line))
    elif st.st_uid != 0 and sm.ctx.root is not None and os.geteuid() == 0:
        out.append(finding("OLX-122", "keyfile " + kp + " uid=" + str(st.st_uid), file, line))
    if stat.S_ISREG(mode) and st.st_size < 32:
        out.append(finding("OLX-125", "keyfile " + kp + " size " + str(st.st_size) + " bytes", file, line))
    pst = safe_stat(real.parent)
    if pst is not None and (pst.st_mode & (stat.S_IWOTH | stat.S_IWGRP)) and not (pst.st_mode & stat.S_ISVTX):
        out.append(finding("OLX-126", "directory " + str(Path(kp).parent) + " mode " + _mode_str(pst.st_mode),
                           file, line))
    return out

def audit_crypttab(sm: SystemModel) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    file = sm.crypttab_file or "/etc/crypttab"
    names: Dict[str, int] = {}
    sources: Dict[str, int] = {}
    for e in sm.crypttab:
        ln, o, key, src = e["line"], e["options"], e["key"], e["source"]
        tag = e["name"] + " (" + mask_uuid(src) + ")"
        if e["name"] in names:
            out.append(finding("OLX-103", "name '" + e["name"] + "' also on line " + str(names[e["name"]]), file, ln))
        names[e["name"]] = ln
        if src in sources:
            out.append(finding("OLX-103", "source " + mask_uuid(src) + " also on line " + str(sources[src]), file, ln))
        sources[src] = ln
        is_swap = "swap" in o
        is_tmp = "tmp" in o
        random_key = key in _RANDOM_KEYS
        plain = "plain" in o or (random_key and not any(x in o for x in ("luks", "tcrypt", "bitlk")))
        if plain and not (is_swap or is_tmp) and not random_key:
            out.append(finding("OLX-093", tag + ": plain mode", file, ln))
            if "cipher" not in o:
                out.append(finding("OLX-094", tag + ": options '" + e["raw_opts"] + "'", file, ln))
        elif plain and "cipher" not in o:
            out.append(finding("OLX-094", tag + ": random-key " + ("swap" if is_swap else "volume") +
                               " without cipher=", file, ln))
        if "cipher" in o: out.extend(analyze_cipher(o["cipher"], (_int(o.get("size"), 0) or 0), file, tag, ln))
        if not any(x in o for x in ("luks", "plain", "tcrypt", "bitlk", "swap", "tmp", "fvault2")) and not random_key:
            out.append(finding("OLX-092", tag + ": options '" + (e["raw_opts"] or "<none>") + "'", file, ln))
        if "discard" in o or "allow-discards" in o: out.append(finding("OLX-091", tag + ": discard", file, ln))
        if o.get("tries") == "0": out.append(finding("OLX-095", tag + ": tries=0", file, ln))
        if _KNAME_RE.match(src):
            out.append(finding("OLX-096", tag + ": kernel device name", file, ln,
                               severity="medium" if (plain or is_swap) else None))
        if o.get("password-echo", "").lower() in ("yes", "true", "1"):
            out.append(finding("OLX-097", tag + ": password-echo=" + o["password-echo"], file, ln))
        if "keyscript" in o: out.append(finding("OLX-098", tag + ": keyscript=" + o["keyscript"], file, ln))
        if "header" in o:
            out.append(finding("OLX-101", tag + ": header=" + o["header"], file, ln))
            out.append(finding("OLX-004", tag + ": detached header " + o["header"], file, ln))
            hp = o["header"].split(":", 1)[0]
            if hp.startswith("/boot") or hp.startswith("/efi"):
                out.append(finding("OLX-138", tag + ": header on " + hp, file, ln))
            else:
                m = sm.mount_for(hp)
                if m is not None and sm.enc_status(m["source"]) == "no":
                    out.append(finding("OLX-138", tag + ": header on unencrypted " + m["mount"], file, ln))
        if any(k in o for k in ("tpm2-device", "fido2-device", "pkcs11-uri")):
            out.append(finding("OLX-102", tag + ": " + ",".join(k for k in o if k.endswith(("-device", "-uri"))),
                               file, ln))
        if is_swap and not random_key:
            out.append(finding("OLX-111", tag + ": swap keyed by '" + (key if key.startswith("/") else
                                                                         mask_secret(key)) + "'", file, ln))
        if key not in _NO_KEY and not key.startswith("/") and not re.match(r"^(UUID|LABEL|PARTUUID)=", key):
            out.append(finding("OLX-142", tag + ": password field " + mask_secret(key), file, ln))
        elif key.startswith("/") and not random_key: out.extend(audit_keyfile(sm, key, e, file))
    return out

def audit_fstab(sm: SystemModel) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    file = sm.fstab_file or "/etc/fstab"
    if not sm.fstab: return out
    status: Dict[str, str] = {}
    swaps = [e for e in sm.fstab if e["type"] == "swap"]
    any_enc = False
    for e in sm.fstab:
        st = sm.enc_status(e["source"])
        status[e["mount"]] = st
        if st in ("yes", "lvm"): any_enc = True
    for e in swaps:
        st = sm.enc_status(e["source"])
        src = mask_uuid(e["source"])
        if st == "ram": out.append(finding("OLX-118", "swap on " + src, file, e["line"]))
        elif st == "no": out.append(finding("OLX-110", "swap " + src + " is not a dm-crypt mapping", file, e["line"]))
        elif st == "unknown":
            if e["source"].startswith("/") and not e["source"].startswith("/dev/"):
                rm = sm.mount_for(e["source"])
                rst = sm.enc_status(rm["source"]) if rm else "unknown"
                if rst == "no":
                    out.append(finding("OLX-110", "swap file " + e["source"] + " on unencrypted " +
                                       (rm["mount"] if rm else "?"), file, e["line"]))
                continue
            out.append(finding("OLX-110", "swap " + src + " — encryption could not be proven", file, e["line"],
                               severity="medium"))
        if e["source"].startswith("/dev/mapper/"):
            n = e["source"][len("/dev/mapper/"):]
            ent = next((c for c in sm.crypttab if c["name"] == n), None)
            if ent is not None and ent["key"] not in _RANDOM_KEYS and "luks" not in ent["options"] \
                    and "swap" not in ent["options"]:
                out.append(finding("OLX-111", "swap mapping " + n + " key=" +
                                   (ent["key"] if ent["key"].startswith("/") else mask_secret(ent["key"])),
                                   file, e["line"]))
    root = next((e for e in sm.fstab if e["mount"] == "/"), None)
    home = next((e for e in sm.fstab if e["mount"] == "/home"), None)
    rs = sm.enc_status(root["source"]) if root else "unknown"
    hs = sm.enc_status(home["source"]) if home else ""
    if root and rs == "no" and hs in ("yes", "lvm"):
        out.append(finding("OLX-113", "/ on " + mask_uuid(root["source"]) + ", /home on " + mask_uuid(home["source"]),
                           file, root["line"]))
    elif root and rs == "no": out.append(finding("OLX-114", "/ on " + mask_uuid(root["source"]), file, root["line"]))
    elif root and rs == "unknown" and not sm.crypttab:
        out.append(finding("OLX-114", "/ on " + mask_uuid(root["source"]) + " and no crypttab entries", file,
                           root["line"]))
    tmp = next((e for e in sm.fstab if e["mount"] == "/tmp"), None)
    if tmp is not None:
        if tmp["type"] == "tmpfs": out.append(finding("OLX-117", "/tmp tmpfs", file, tmp["line"]))
        else:
            ts = sm.enc_status(tmp["source"])
            if ts == "no" or (ts == "unknown" and not sm.crypttab):
                out.append(finding("OLX-112", "/tmp on " + mask_uuid(tmp["source"]) + " (" + tmp["type"] + ")",
                                   file, tmp["line"]))
    else:
        tmp_unit = False
        for cand in ("etc/systemd/system/local-fs.target.wants/tmp.mount", "etc/systemd/system/tmp.mount"):
            if sm.ctx.root is not None and _pok(sm.ctx.root / cand, "exists"): tmp_unit = True
            elif sm.ctx.live and _pok(Path("/" + cand), "exists"): tmp_unit = True
        if not tmp_unit and rs == "no":
            out.append(finding("OLX-112", "/tmp lives on unencrypted root " + mask_uuid(root["source"] if root else "?"),
                               file, root["line"] if root else 0))
    for e in sm.fstab:
        mnt = e["mount"]
        st = status.get(mnt, "unknown")
        if mnt in ("/var", "/var/tmp", "/var/log") and st == "no":
            out.append(finding("OLX-115", mnt + " on " + mask_uuid(e["source"]), file, e["line"]))
        elif (any_enc and st == "no" and mnt.startswith("/") and mnt not in ("/", "/boot", "/boot/efi", "/efi",
                                                                              "/tmp", "/home", "/var", "/var/tmp",
                                                                              "/var/log")
              and e["type"] not in ("swap", "tmpfs", "proc", "sysfs", "nfs", "nfs4", "cifs", "iso9660", "udf",
                                    "devpts", "vfat", "fuse")
              and "noauto" not in e["options"]):
            out.append(finding("OLX-119", mnt + " on " + mask_uuid(e["source"]) + " (" + e["type"] + ")", file, e["line"]))
        if "discard" in e["options"] and st in ("yes", "lvm"):
            out.append(finding("OLX-116", mnt + ": discard", file, e["line"]))
    return out

_BACKUP_DIRS = ("root", "etc/luks", "etc/cryptsetup", "var/backups", "boot", "home", "srv/backup", "opt/backup")
_BACKUP_NAME_RE = re.compile(r"(luks|header|hdr).*\.(img|bin|bak|backup|raw)$|^luksheader", re.I)

def find_header_backups(ctx: Ctx) -> List[Path]:
    base = ctx.root if ctx.root is not None else (Path("/") if ctx.live else None)
    if base is None: return []
    found: List[Path] = []
    for d in _BACKUP_DIRS:
        top = base / d
        if not _pok(top, "is_dir"): continue
        try:
            for dirpath, dirnames, filenames in os.walk(top):
                depth = Path(dirpath).relative_to(top).parts
                if len(depth) >= 2: dirnames[:] = []
                for fn in filenames:
                    p = Path(dirpath) / fn
                    if _BACKUP_NAME_RE.search(fn) and _pok(p, "is_file") and is_luks_image(p): found.append(p)
                if len(found) > 50: return found
        except OSError:
            continue
    return found

def audit_backups(sm: SystemModel) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    if sm.ctx.root is None and not sm.ctx.live: return out
    bks = find_header_backups(sm.ctx)
    if not bks and (sm.crypttab or sm.volumes):
        out.append(finding("OLX-130", "searched " + ", ".join("/" + d for d in _BACKUP_DIRS[:5]) + " …",
                           sm.ctx.label(sm.ctx.root or Path("/"))))
    for b in bks:
        st = safe_stat(b)
        if st is not None and st.st_mode & (stat.S_IRGRP | stat.S_IROTH):
            out.append(finding("OLX-131", sm.ctx.label(b) + " mode " + _mode_str(st.st_mode), sm.ctx.label(b)))
        if sm.ctx.label(b).startswith("/boot"):
            out.append(finding("OLX-138", "header backup on /boot: " + sm.ctx.label(b), sm.ctx.label(b)))
    return out

def _read_text(p: Path, limit: int = 1048576) -> str:
    with open(p, "rb") as f:
        return f.read(limit).decode("utf-8", "replace")

def audit_initramfs(sm: SystemModel) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    base = sm.ctx.root if sm.ctx.root is not None else (Path("/") if sm.ctx.live else None)
    if base is None: return out
    pattern = ""
    hook = base / "etc/cryptsetup-initramfs/conf-hook"
    if _pok(hook, "is_file"):
        for ln in _read_text(hook).splitlines():
            m = re.match(r"^\s*KEYFILE_PATTERN\s*=\s*\"?([^\"#]*)\"?", ln)
            if m and m.group(1).strip(): pattern = m.group(1).strip()
    dracut_keys = []
    ddir = base / "etc/dracut.conf.d"
    if _pok(ddir, "is_dir"):
        for p in sorted(ddir.glob("*.conf")):
            try:
                t = _read_text(p)
            except OSError:
                continue
            for m in re.finditer(r"install_items\+?=\s*\"([^\"]*)\"", t):
                for item in m.group(1).split():
                    if re.search(r"\.(key|keyfile|bin)$|/keys?/|cryptsetup-keys", item): dracut_keys.append(item)
    if not pattern and not dracut_keys: return out
    umask = ""
    conf = base / "etc/initramfs-tools/initramfs.conf"
    if _pok(conf, "is_file"):
        for ln in _read_text(conf).splitlines():
            m = re.match(r"^\s*UMASK\s*=\s*(\S+)", ln)
            if m: umask = m.group(1)
    if pattern and umask not in ("0077", "077"):
        out.append(finding("OLX-127", "KEYFILE_PATTERN=" + pattern + ", UMASK=" + (umask or "<unset>"),
                           sm.ctx.label(hook)))
    bdir = base / "boot"
    if _pok(bdir, "is_dir"):
        for p in sorted(list(bdir.glob("initrd.img*")) + list(bdir.glob("initramfs*.img"))):
            st = safe_stat(p)
            if st is not None and st.st_mode & stat.S_IROTH:
                out.append(finding("OLX-128", sm.ctx.label(p) + " mode " + _mode_str(st.st_mode) +
                                   " (keys embedded: " + (pattern or ",".join(dracut_keys)) + ")", sm.ctx.label(p)))
    return out

def audit_keys_dir(sm: SystemModel) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    base = sm.ctx.root if sm.ctx.root is not None else (Path("/") if sm.ctx.live else None)
    if base is None: return out
    for d in ("etc/cryptsetup-keys.d", "run/cryptsetup-keys.d"):
        kd = base / d
        if not _pok(kd, "is_dir"): continue
        try:
            for p in sorted(kd.iterdir()):
                if _pok(p, "is_file"):
                    out.extend(audit_keyfile(sm, "/" + d + "/" + p.name, {"source": "", "line": 0},
                                             "/" + d))
        except OSError:
            continue
    return out

def audit_system(sm: SystemModel) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    if sm.crypttab_file and CONFIG.get("check_perms", True) and (sm.ctx.root is not None or sm.ctx.live):
        st = safe_stat(sm.ctx.real("/etc/crypttab"))
        if st is not None and st.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
            ff.append(finding("OLX-099", "/etc/crypttab mode " + _mode_str(st.st_mode), sm.crypttab_file))
    _safe_run(ff, lambda: audit_crypttab(sm), "crypttab")
    _safe_run(ff, lambda: audit_fstab(sm), "fstab")
    _safe_run(ff, lambda: audit_backups(sm), "backups")
    _safe_run(ff, lambda: audit_initramfs(sm), "initramfs")
    _safe_run(ff, lambda: audit_keys_dir(sm), "keys.d")
    # cross-check: volumes without integrity are reported per volume; LUKS1 inventory here
    return ff

def system_summary(sm: SystemModel) -> Dict[str, Any]:
    s: Dict[str, Any] = {"role": "system layout"}
    s["crypttab"] = str(len(sm.crypttab)) + " entr" + ("y" if len(sm.crypttab) == 1 else "ies")
    s["fstab"] = str(len(sm.fstab)) + " mounts"
    for mnt in ("/", "/home", "/tmp", "/var", "/boot"):
        e = next((x for x in sm.fstab if x["mount"] == mnt), None)
        if e: s[mnt] = e["type"] + " on " + mask_uuid(e["source"]) + " [" + sm.enc_status(e["source"]) + "]"
    sw = [x for x in sm.fstab if x["type"] == "swap"]
    if sw: s["swap"] = ", ".join(mask_uuid(x["source"]) + " [" + sm.enc_status(x["source"]) + "]" for x in sw)
    return s

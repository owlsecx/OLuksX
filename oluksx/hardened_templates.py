from __future__ import annotations

import re
import textwrap
from typing import Dict, Optional

from .finding_model import CATEGORIES
from .rule_catalogue import RULES

# ═══════════════════════════════════════════════════════════════
# HARDENED TEMPLATES
# ═══════════════════════════════════════════════════════════════


TEMPLATES: Dict[str, str] = {
"crypttab": """# /etc/crypttab — hardened baseline (OLuksX)
# <name>     <source device>                                  <key>          <options>
# Root: LUKS2, unlocked by TPM2 + PIN (fallback: passphrase / recovery key). No discard.
cryptroot    UUID=<luks-uuid>                                  none           luks,tpm2-device=auto,tries=3
# Data volume: keyfile kept INSIDE the encrypted root (root:root 0400)
cryptdata    UUID=<data-luks-uuid>                             /etc/cryptsetup-keys.d/cryptdata.key  luks,tries=3
# Swap: fresh random key every boot (no hibernation) — stable path + offset guard
cryptswap    /dev/disk/by-partlabel/swap                       /dev/urandom   swap,cipher=aes-xts-plain64,size=512,sector-size=4096
# /tmp alternative to tmpfs: random-key plain crypt, re-created at every boot
# crypttmp   /dev/disk/by-partlabel/tmp                        /dev/urandom   tmp=ext4,cipher=aes-xts-plain64,size=512
""",
"fstab": """# /etc/fstab — encryption-aware layout (OLuksX)
/dev/mapper/cryptroot   /          ext4   defaults                         0 1
UUID=<boot-uuid>        /boot      ext4   defaults,nodev,nosuid,noexec     0 2
UUID=<esp-uuid>         /boot/efi  vfat   umask=0077,shortname=winnt       0 2
/dev/mapper/cryptswap   none       swap   sw                               0 0
tmpfs                   /tmp       tmpfs  defaults,nosuid,nodev,noexec,size=2G,mode=1777  0 0
""",
"cryptsetup": """# cryptsetup — hardened command lines (OLuksX). Review device names before running!
# 1. New volume: LUKS2, AES-256-XTS, Argon2id 1 GiB / t=4, 4K sectors
cryptsetup luksFormat --type luks2 --cipher aes-xts-plain64 --key-size 512 \\
    --hash sha256 --pbkdf argon2id --pbkdf-memory 1048576 --pbkdf-parallel 4 \\
    --iter-time 4000 --sector-size 4096 --use-random /dev/disk/by-id/<disk>-part3
# 1b. High assurance: authenticated encryption (dm-integrity, slower, no discard)
cryptsetup luksFormat --type luks2 --cipher aes-xts-plain64 --key-size 512 \\
    --integrity hmac-sha256 --pbkdf argon2id --pbkdf-memory 1048576 /dev/disk/by-id/<disk>-part4
# 2. Header backup — store OFFLINE, chmod 0400, destroy after passphrase rotation
cryptsetup luksHeaderBackup /dev/<dev> --header-backup-file /media/offline/<dev>-luks-hdr.img
# 3. LUKS1 → LUKS2 in place (after backup), then upgrade every keyslot to Argon2id
cryptsetup convert --type luks2 /dev/<dev>
cryptsetup luksConvertKey --key-slot 0 --pbkdf argon2id --pbkdf-memory 1048576 /dev/<dev>
# 4. Re-encrypt weak cipher (cbc / 256-bit XTS) online
cryptsetup reencrypt --cipher aes-xts-plain64 --key-size 512 /dev/<dev>
# 5. Disable persistent discards / remove stale keyslot or token
cryptsetup refresh --persistent <mapping-name>
cryptsetup luksKillSlot /dev/<dev> <N>; cryptsetup token remove --token-id <N> /dev/<dev>
""",
"cryptenroll": """# systemd-cryptenroll — hardware unlock with second factor (OLuksX)
# TPM2 + PIN, bound to firmware + Secure Boot state (re-enroll after firmware updates)
systemd-cryptenroll /dev/<dev> --wipe-slot=tpm2 --tpm2-device=auto \\
    --tpm2-with-pin=yes --tpm2-pcrs=0+2+7
# TPM2 with signed PCR 11 policy (UKI) — survives kernel updates
systemd-cryptenroll /dev/<dev> --tpm2-device=auto --tpm2-with-pin=yes \\
    --tpm2-public-key=/etc/systemd/tpm2-pcr-public-key.pem --tpm2-public-key-pcrs=11 --tpm2-pcrs=7
# FIDO2 with touch + PIN
systemd-cryptenroll /dev/<dev> --wipe-slot=fido2 --fido2-device=auto \\
    --fido2-with-user-presence=yes --fido2-with-client-pin=yes
# Offline recovery key (print / password manager)
systemd-cryptenroll /dev/<dev> --recovery-key
# Clevis/Tang: pin thumbprints and require 2 of {tang1, tang2, tpm2}
clevis luks bind -d /dev/<dev> sss '{"t":2,"pins":{"tang":[{"url":"https://tang1.example","thp":"<thp1>"},
   {"url":"https://tang2.example","thp":"<thp2>"}],"tpm2":{"pcr_bank":"sha256","pcr_ids":"0,7"}}}'
""",
"initramfs": """# Keyfiles in the initramfs — only if /boot itself is encrypted (OLuksX)
# /etc/cryptsetup-initramfs/conf-hook
KEYFILE_PATTERN="/etc/cryptsetup-keys.d/*.key"
# /etc/initramfs-tools/initramfs.conf
UMASK=0077
# then:  update-initramfs -u -k all && chmod 0600 /boot/initrd.img-*
# keyfile: dd if=/dev/urandom of=/etc/cryptsetup-keys.d/cryptdata.key bs=64 count=1
#          chown root:root ... && chmod 0400 ...
""",
}

def template_text(which: str) -> str:
    if which == "all": return "\n".join(TEMPLATES[k] for k in TEMPLATES)
    return TEMPLATES.get(which, "")

def explain_rule(rid: str) -> Optional[str]:
    rid = rid.strip().upper()
    if re.fullmatch(r"\d{1,3}", rid): rid = "OLX-" + rid.zfill(3)
    r = RULES.get(rid)
    if not r: return None
    L = [r["id"] + " — " + r["title"],
         "Severity : " + r["severity"].upper(),
         "Category : " + CATEGORIES.get(r["category"], r["category"]),
         "CWE      : " + (r["cwe"] or "-"),
         "ATT&CK   : " + (r["mitre"] or "-"), "",
         "Why it matters:"]
    L.extend("  " + x for x in textwrap.wrap(r["description"], 76))
    L.append("")
    L.append("Remediation:")
    L.extend("  " + x for x in textwrap.wrap(r["remediation"], 76))
    return "\n".join(L) + "\n"

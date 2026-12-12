from __future__ import annotations

from typing import Any, Dict, Optional

from .finding_model import _SEV_PENALTY

# ═══════════════════════════════════════════════════════════════
# RULE CATALOGUE  (id → metadata; CWE + MITRE ATT&CK mapping)
# ═══════════════════════════════════════════════════════════════


RULES: Dict[str, Dict[str, str]] = {}

def _rule(rid: str, cat: str, sev: str, title: str, cwe: str, mitre: str,
          description: str, remediation: str) -> None:
    RULES[rid] = {"id": rid, "category": cat, "severity": sev, "title": title,
                  "cwe": cwe, "mitre": mitre, "description": description,
                  "remediation": remediation}

# ── Format & header ────────────────────────────────────────────
_rule("OLX-001", "format", "high", "Volume uses legacy LUKS1 format", "CWE-916", "T1110.002",
      "LUKS1 only supports PBKDF2 (no memory-hard Argon2), has no redundant header copy, no metadata checksum, no tokens and no authenticated-"
      "encryption support. GPU/ASIC offline cracking of a stolen header is orders of magnitude cheaper than for Argon2id.",
      "Convert in place after a header backup: `cryptsetup luksHeaderBackup DEV --header-backup-file hdr.img && cryptsetup convert --type luks2 "
      "DEV`, then re-add every passphrase with `cryptsetup luksConvertKey --pbkdf argon2id DEV`.")
_rule("OLX-002", "format", "medium", "LUKS2 header checksum mismatch", "CWE-354", "T1565.001",
      "The SHA-256 checksum stored in the LUKS2 binary header does not match the header + JSON area. The metadata is corrupted or was edited "
      "outside cryptsetup (tampering).",
      "Run `cryptsetup repair DEV` only after taking a raw copy of the first 16 MiB; compare with your header backup and investigate unexpected "
      "edits.")
_rule("OLX-003", "format", "medium", "LUKS2 secondary header missing or inconsistent", "CWE-1232", "T1485",
      "LUKS2 keeps a second copy of the binary header + JSON. It is missing, has a different sequence id, or a different UUID — a single sector "
      "failure could brick the volume.",
      "Let cryptsetup rewrite both copies (`cryptsetup config DEV --label NAME`) and keep an off-device header backup.")
_rule("OLX-004", "header", "info", "Detached LUKS header in use", "CWE-1232", "T1485",
      "The volume uses a detached header (`header=` / `--header`). This gives plausible deniability and hides metadata, but losing the header "
      "file means losing the data, and its storage location becomes the crown jewel.",
      "Store the detached header on encrypted or removable media with 0600 permissions and keep at least one offline copy.")
_rule("OLX-005", "format", "info", "Unknown LUKS version / unparsable header", "CWE-20", "",
      "The input looked like a LUKS header but the version or layout was not recognised.",
      "Verify the input is a `cryptsetup luksDump` output, LUKS2 JSON metadata or a raw header.")
_rule("OLX-006", "format", "medium", "LUKS2 requirements flag present (reencryption pending)", "CWE-460", "T1485",
      "The header carries mandatory requirements (e.g. `online-reencrypt`). An interrupted reencryption leaves part of the device under the old "
      "key/cipher and blocks old tools.",
      "Finish or roll back with `cryptsetup reencrypt --resume-only DEV` and verify `luksDump` shows no requirements.")
_rule("OLX-007", "format", "info", "Small LUKS2 metadata area", "CWE-1188", "",
      "The LUKS2 JSON metadata area is 16 KiB (the default). Many tokens (TPM2 + FIDO2 + Clevis + recovery) can exhaust it and enrollments will "
      "fail.",
      "When formatting new volumes consider `--luks2-metadata-size 64k --luks2-keyslots-size 16m`.")
_rule("OLX-008", "format", "low", "LUKS2 epoch / sequence id very high", "CWE-1188", "",
      "A very high header sequence id indicates frequent metadata rewrites (automation re-enrolling keys in a loop) — every rewrite of a keyslot "
      "is a chance of residual data.",
      "Review provisioning scripts; avoid recurring luksAddKey/luksKillSlot cycles.")

# ── KDF ────────────────────────────────────────────────────────
_rule("OLX-010", "kdf", "high", "Keyslot uses PBKDF2 (not memory-hard)", "CWE-916", "T1110.002",
      "PBKDF2 is purely compute-bound and parallelises perfectly on GPUs/ASICs. A stolen header protected by PBKDF2 can be attacked at millions "
      "of guesses per second.",
      "`cryptsetup luksConvertKey DEV --key-slot N --pbkdf argon2id --pbkdf-memory 1048576 --iter-time 4000`.")
_rule("OLX-011", "kdf", "critical", "PBKDF2 iteration count critically low", "CWE-916", "T1110.002",
      "The keyslot PBKDF2 iteration count is below the critical threshold (default 100,000). Volumes created on slow hardware or with `--iter-"
      "time 1` end up with trivially brute-forceable passphrases.",
      "Re-wrap the keyslot: `cryptsetup luksConvertKey DEV --key-slot N --pbkdf argon2id` (LUKS2) or `cryptsetup luksChangeKey --iter-time 5000 "
      "DEV` (LUKS1).")
_rule("OLX-012", "kdf", "medium", "PBKDF2 iteration count below recommended", "CWE-916", "T1110.002",
      "The PBKDF2 iteration count is below the recommended floor (default 1,000,000).",
      "Increase `--iter-time` (e.g. 4000 ms) or migrate the slot to Argon2id.")
_rule("OLX-013", "kdf", "medium", "Argon2 memory cost below 1 GiB", "CWE-916", "T1110.002",
      "Argon2 memory cost below 1 GiB reduces the memory-hardness that makes GPU cracking expensive. cryptsetup lowers memory automatically on "
      "small machines at format time.",
      "`cryptsetup luksConvertKey DEV --key-slot N --pbkdf argon2id --pbkdf-memory 1048576`.")
_rule("OLX-014", "kdf", "high", "Argon2 memory cost very low", "CWE-916", "T1110.002",
      "Argon2 memory cost is below the critical floor (default 256 MiB) — close to PBKDF2-level resistance against massively parallel attackers.",
      "Re-wrap the keyslot with at least 1 GiB memory and time cost ≥ 4.")
_rule("OLX-015", "kdf", "low", "Argon2 time cost low", "CWE-916", "T1110.002",
      "Argon2 time (iteration) cost is below the configured minimum (default 4).",
      "Use `--pbkdf-force-iterations 4` or a longer `--iter-time` when re-wrapping the key.")
_rule("OLX-016", "kdf", "low", "Keyslot uses argon2i instead of argon2id", "CWE-327", "T1110.002",
      "argon2i is data-independent and weaker against time-memory trade-off attacks than the hybrid argon2id recommended by RFC 9106.",
      "`cryptsetup luksConvertKey DEV --key-slot N --pbkdf argon2id`.")
_rule("OLX-017", "kdf", "info", "Argon2 single-threaded (parallel = 1)", "CWE-1188", "",
      "Argon2 parallelism of 1 forces a long unlock time for the same memory cost; it is not a weakness by itself but often indicates a benchmark"
      " on a constrained machine.",
      "Use `--pbkdf-parallel 4` on multi-core systems.")
_rule("OLX-018", "kdf", "medium", "Weak PBKDF hash (SHA-1 / RIPEMD-160)", "CWE-328", "T1110.002",
      "The PBKDF2/AF hash is SHA-1 or RIPEMD-160 (old LUKS1 defaults). While HMAC-SHA1 is not broken for PBKDF2 it is faster on GPUs and deprecated.",
      "Re-wrap with `--hash sha256` (LUKS1: `cryptsetup-reencrypt --hash sha256`) or convert to LUKS2/Argon2id.")
_rule("OLX-019", "kdf", "low", "Volume-key digest iterations low", "CWE-916", "T1110.002",
      "The digest that verifies a candidate volume key uses few PBKDF2 iterations (< 1000), which slightly speeds up candidate key verification.",
      "Reformat or reencrypt with current cryptsetup defaults (digest iteration benchmark).")
_rule("OLX-020", "kdf", "medium", "Mixed KDF strength across keyslots", "CWE-1390", "T1110.002",
      "At least one keyslot is strongly protected while another uses a much weaker KDF. An attacker always picks the weakest slot.",
      "Bring every passphrase slot to Argon2id ≥ 1 GiB or remove obsolete slots with `luksKillSlot`.")
_rule("OLX-021", "kdf", "info", "PBKDF parameters not visible", "CWE-1059", "",
      "KDF parameters could not be extracted for one or more keyslots.",
      "Provide `cryptsetup luksDump` output or the raw header for a complete review.")

# ── Cipher ─────────────────────────────────────────────────────
_rule("OLX-030", "cipher", "high", "aes-cbc-plain (predictable IV, watermarking)", "CWE-329", "T1005",
      "CBC with a `plain`/`plain64` IV is vulnerable to watermarking attacks: an attacker can prove the presence of specially crafted files and "
      "manipulate blocks (malleability).",
      "Reencrypt to aes-xts-plain64 with a 512-bit key: `cryptsetup reencrypt DEV --cipher aes-xts-plain64 --key-size 512`.")
_rule("OLX-031", "cipher", "medium", "aes-cbc-essiv mode (legacy, malleable)", "CWE-327", "T1005",
      "CBC-ESSIV fixes watermarking but remains malleable at block level (bit-flipping across the next block) and is slower than XTS.",
      "Reencrypt to aes-xts-plain64 (`cryptsetup reencrypt --cipher aes-xts-plain64 --key-size 512`).")
_rule("OLX-032", "cipher", "critical", "ECB mode used for disk encryption", "CWE-327", "T1005",
      "ECB encrypts identical plaintext blocks to identical ciphertext — structure and content patterns leak directly.",
      "Reencrypt immediately to aes-xts-plain64 with a 512-bit key.")
_rule("OLX-033", "cipher", "medium", "XTS with 256-bit key (= AES-128)", "CWE-326", "T1005",
      "XTS splits the key in two halves; a 256-bit XTS key gives AES-128 security, which is weaker against multi-target and future (Grover) "
      "attacks than AES-256.",
      "Reencrypt with `--key-size 512` (AES-256-XTS).")
_rule("OLX-034", "cipher", "medium", "Short volume key (< 256 bit, non-XTS)", "CWE-326", "T1005",
      "The volume key is shorter than 256 bits for a non-XTS mode.",
      "Reencrypt with a 256-bit (CBC/ESSIV) or 512-bit (XTS) key.")
_rule("OLX-035", "cipher", "critical", "cipher_null — data stored unencrypted", "CWE-311", "T1005",
      "The segment or keyslot uses `cipher_null` (used transiently during reencryption or by misconfiguration). The data is in clear text.",
      "Finish the pending reencryption or reformat with aes-xts-plain64.")
_rule("OLX-036", "cipher", "high", "Legacy / weak block cipher", "CWE-327", "T1005",
      "The cipher is DES, 3DES, Blowfish, CAST5 or another 64-bit-block / deprecated cipher.",
      "Reencrypt to aes-xts-plain64 (or serpent/twofish-xts-plain64 if required by policy).")
_rule("OLX-037", "cipher", "low", "32-bit `plain` IV on large device", "CWE-1335", "T1005",
      "The `plain` IV wraps at 2^32 sectors (2 TiB with 512-byte sectors) causing IV reuse on large devices.",
      "Use `plain64` (e.g. aes-xts-plain64).")
_rule("OLX-038", "cipher", "info", "512-byte encryption sector size", "CWE-1188", "",
      "LUKS2 supports 4096-byte encryption sectors which are faster and match modern drives.",
      "For new volumes on 4Kn/NVMe use `--sector-size 4096`.")
_rule("OLX-039", "cipher", "info", "Adiantum / XChaCha cipher", "CWE-1188", "",
      "Adiantum is a sound choice for devices without AES acceleration; documented for awareness.",
      "Keep if the platform lacks AES-NI/ARMv8-CE; otherwise prefer aes-xts-plain64.")
_rule("OLX-040", "cipher", "info", "Non-AES XTS cipher (Serpent / Twofish)", "CWE-1188", "",
      "Serpent/Twofish XTS are secure but lack hardware acceleration.",
      "No action required; consider AES-XTS for performance.")
_rule("OLX-041", "cipher", "low", "Keyslot area encrypted with weaker cipher than data", "CWE-326", "T1005",
      "LUKS2 keyslot area encryption uses a weaker mode or shorter key than the data segment.",
      "Re-add the keyslot with `--keyslot-cipher aes-xts-plain64 --keyslot-key-size 512`.")

# ── Keyslots ───────────────────────────────────────────────────
_rule("OLX-050", "keyslots", "low", "Many keyslots in use", "CWE-1390", "T1110",
      "More active keyslots than the configured maximum (default 3). Every slot is an additional secret that can be guessed, leaked or forgotten.",
      "Inventory slots (`cryptsetup luksDump`), remove obsolete ones with `cryptsetup luksKillSlot DEV N`.")
_rule("OLX-051", "keyslots", "medium", "Excessive keyslots (≥ 6)", "CWE-1390", "T1110",
      "Six or more keyslots are active — typical for volumes cloned from a golden image or shared across a team.",
      "Rotate to per-user / per-device slots and kill stale ones.")
_rule("OLX-052", "keyslots", "medium", "Stale / unbound keyslot", "CWE-459", "T1110",
      "A LUKS2 keyslot is not referenced by any digest (cannot unlock) or a token references a missing slot — leftover from failed enrollment or "
      "tampering.",
      "Inspect with `cryptsetup luksDump`, then `cryptsetup luksKillSlot DEV N` / `cryptsetup token remove`.")
_rule("OLX-053", "keyslots", "high", "No active keyslot", "CWE-1232", "T1485",
      "The header has no usable keyslot — the volume can only be opened with a volume-key backup, or it was intentionally wiped (luksErase).",
      "Restore from header backup if this was not intentional.")
_rule("OLX-054", "keyslots", "low", "Non-default AF stripes", "CWE-1188", "",
      "Anti-forensic splitter stripes differ from 4000; fewer stripes reduce resistance to residual keyslot data on flash.",
      "Re-add the keyslot with current cryptsetup defaults.")
_rule("OLX-055", "keyslots", "info", "Single keyslot — no recovery path", "CWE-1232", "T1485",
      "Only one keyslot exists. Forgetting the passphrase or a damaged slot loses the data.",
      "Add a recovery key (`systemd-cryptenroll --recovery-key DEV`) stored offline.")
_rule("OLX-056", "keyslots", "low", "Keyslot priority set to 'prefer' on token-bound slot", "CWE-1188", "",
      "A keyslot marked `prefer` is tried first; preferring a TPM-only slot weakens the intended unlock order on multi-factor setups.",
      "`cryptsetup config DEV --key-slot N --priority normal`.")
_rule("OLX-057", "keyslots", "info", "All keyslots token-bound (no passphrase slot)", "CWE-1232", "T1485",
      "Every keyslot is bound to a hardware token. If the TPM is reset or the FIDO2 key lost there is no fallback.",
      "Add an offline recovery key slot.")
_rule("OLX-058", "keyslots", "pass", "Recovery key enrolled", "", "",
      "A systemd recovery key slot exists.",
      "Keep the recovery key offline (printed / password manager).")

# ── TPM2 ───────────────────────────────────────────────────────
_rule("OLX-060", "tpm2", "high", "TPM2 enrolled without PIN", "CWE-308", "T1200",
      "The systemd-tpm2 token unseals the volume key automatically. Anyone holding the machine boots straight to the login prompt; cold-boot, "
      "DMA, bus-sniffing (TPM SPI/LPC) and boot-chain attacks then recover the key.",
      "Re-enroll with a PIN: `systemd-cryptenroll DEV --wipe-slot=tpm2 --tpm2-device=auto --tpm2-with-pin=yes --tpm2-pcrs=0+7`.")
_rule("OLX-061", "tpm2", "medium", "TPM2 bound only to PCR 7", "CWE-1326", "T1542.003",
      "PCR 7 measures only the Secure Boot policy. Any binary signed by an enrolled key (e.g. vulnerable shim/grub, CVE-2022-21894 'baton drop') "
      "can unseal the key.",
      "Bind additionally to PCR 0/2/4 or use signed PCR 11 policies (`--tpm2-public-key` + `--tpm2-pcrs=7`) with a PIN.")
_rule("OLX-062", "tpm2", "high", "TPM2 bound to no PCRs", "CWE-1326", "T1542",
      "The TPM2 policy has no PCR binding — the key is released regardless of what was booted (any OS on a live USB can unseal it).",
      "Re-enroll with `--tpm2-pcrs=7` at minimum (plus PIN) or a signed PCR policy.")
_rule("OLX-063", "tpm2", "low", "TPM2 uses SHA-1 PCR bank", "CWE-328", "T1542",
      "PCR measurements in the SHA-1 bank are subject to collision-based attacks; SHA-256 is preferred.",
      "`systemd-cryptenroll ... --tpm2-pcrs=7 --tpm2-pcrlock` or select the sha256 bank.")
_rule("OLX-064", "tpm2", "info", "TPM2 signed PCR policy (public key) in use", "CWE-1326", "",
      "The token is bound to a signed PCR policy (UKI / pcrlock), which survives updates.",
      "Ensure the signing key is protected and PCR 11 phases are configured.")
_rule("OLX-065", "tpm2", "info", "TPM2 token without parameter encryption salt", "CWE-319", "T1557",
      "No tpm2-salt / session encryption metadata found; older enrollments may transmit the unsealed secret over the bus in clear.",
      "Re-enroll with a recent systemd (≥ 252) which encrypts the TPM session.")
_rule("OLX-066", "tpm2", "pass", "TPM2 enrolled with PIN", "", "",
      "TPM2 unlock requires a PIN (TPM + knowledge factor).",
      "Keep dictionary-attack lockout enabled on the TPM.")

# ── FIDO2 / PKCS#11 ────────────────────────────────────────────
_rule("OLX-070", "fido2", "medium", "FIDO2 token without user presence", "CWE-308", "T1200",
      "`fido2-up-required` is false: an attached authenticator releases the secret without a touch — malware or an attacker with the laptop and "
      "the key plugged in can unlock silently.",
      "Re-enroll: `systemd-cryptenroll DEV --wipe-slot=fido2 --fido2-device=auto --fido2-with-user-presence=yes --fido2-with-client-pin=yes`.")
_rule("OLX-071", "fido2", "low", "FIDO2 token without client PIN", "CWE-308", "T1200",
      "No FIDO2 PIN is required — possession of the key alone unlocks the disk.",
      "Re-enroll with `--fido2-with-client-pin=yes`.")
_rule("OLX-072", "fido2", "info", "FIDO2 user verification not required", "CWE-308", "",
      "`fido2-uv-required` is false; biometric/PIN UV is optional on the authenticator.",
      "Enable `--fido2-with-user-verification=yes` if your authenticators support it.")
_rule("OLX-073", "fido2", "info", "PKCS#11 / smart-card token", "CWE-1188", "",
      "A systemd-pkcs11 token is enrolled; the slot is protected by the smart-card PIN.",
      "Ensure the certificate's private key is non-exportable and the PIN has retry limits.")
_rule("OLX-074", "fido2", "info", "Unknown / third-party token type", "CWE-1059", "",
      "A LUKS2 token of an unrecognised type is present.",
      "Confirm the token plugin is trusted and expected.")
_rule("OLX-075", "fido2", "critical", "Token metadata contains a secret-like value", "CWE-312", "T1552.001",
      "A token JSON field named like a password/passphrase/key holds an inline value. Token metadata is stored unencrypted in the header.",
      "Remove the token (`cryptsetup token remove --token-id N DEV`) and rotate the secret.")

# ── Clevis / Tang ──────────────────────────────────────────────
_rule("OLX-080", "clevis", "medium", "Clevis Tang server over plain HTTP", "CWE-319", "T1557",
      "The Tang URL uses http://. McCallum-Relyea exchange keeps the key secret, but an on-path attacker can observe unlock events, block them, "
      "or serve a rogue advertisement during (re)binding if the thumbprint is not pinned.",
      'Bind via HTTPS or a dedicated network, and always pin the thumbprint: `clevis luks bind -d DEV tang \'{"url":"https://tang","thp":"..."}\'`.')
_rule("OLX-081", "clevis", "medium", "Clevis Tang-only binding (network unlock alone)", "CWE-308", "T1200",
      "A single Tang binding (threshold 1) means anyone who steals the disk *and* can reach the Tang server (same LAN, stolen whole server) "
      "unlocks it.",
      "Use `sss` with t=2 across tang + tpm2, or two Tang servers on separated networks.")
_rule("OLX-082", "clevis", "high", "Clevis TPM2 pin without PCR binding", "CWE-1326", "T1542",
      "The clevis tpm2 pin has no `pcr_ids` — the key is released to any booted OS.",
      'Rebind: `clevis luks bind -d DEV tpm2 \'{"pcr_bank":"sha256","pcr_ids":"0,7"}\'`.')
_rule("OLX-083", "clevis", "low", "Clevis SSS threshold 1 with multiple pins", "CWE-1390", "",
      "Shamir threshold t=1 means any single pin unlocks — the weakest pin defines security.",
      'Raise the threshold (`"t":2`) when combining pins for defence in depth.')
_rule("OLX-084", "clevis", "info", "Clevis binding present (NBDE)", "CWE-1188", "",
      "The volume is configured for automated unlock via Clevis.",
      "Ensure clevis-luks-askpass/dracut module is installed and Tang keys are rotated.")
_rule("OLX-085", "clevis", "low", "Clevis Tang binding without pinned thumbprint", "CWE-295", "T1557",
      "The tang configuration has no `thp` — the advertisement was trusted on first use.",
      "Rebind with an explicit `thp` obtained out of band (`tang-show-keys`).")

# ── crypttab ───────────────────────────────────────────────────
_rule("OLX-090", "crypttab", "high", "Keyfile stored on an unencrypted filesystem", "CWE-312", "T1552.001",
      "The crypttab keyfile lives on an unencrypted filesystem (often on the same disk). Anyone imaging the disk obtains both ciphertext and key.",
      "Move the keyfile into the encrypted root (and initramfs with UMASK=0077), or use a passphrase / TPM2+PIN / FIDO2.")
_rule("OLX-091", "crypttab", "low", "discard / allow-discards enabled", "CWE-200", "T1005",
      "Passing TRIM through dm-crypt reveals which blocks are free, filesystem type and usage patterns (and can enable hidden-volume detection).",
      "Remove `discard` from crypttab and `--allow-discards` / persistent flag unless SSD wear outweighs the leakage in your threat model.")
_rule("OLX-092", "crypttab", "low", "crypttab entry missing explicit `luks` option", "CWE-1188", "",
      "Without `luks` the device type is auto-detected; if the header is damaged or replaced, some implementations fall back to plain dm-crypt "
      "and happily map garbage.",
      "Add `luks` (and `discard`-free options) to the entry.")
_rule("OLX-093", "crypttab", "medium", "dm-crypt plain mode (no header, no KDF)", "CWE-916", "T1110.002",
      "Plain mode has no salt, no key slots and hashes the passphrase once — trivial to brute-force; typos silently map garbage.",
      "Use LUKS2 for persistent data; plain mode is only acceptable for swap/tmp with a random key.")
_rule("OLX-094", "crypttab", "low", "Plain-mode entry relies on implicit cipher/hash defaults", "CWE-1188", "",
      "No `cipher=` / `hash=` / `size=` — defaults differ between distributions and versions.",
      "Pin `cipher=aes-xts-plain64,size=512` explicitly.")
_rule("OLX-095", "crypttab", "low", "Unlimited passphrase tries (tries=0)", "CWE-307", "T1110.001",
      "`tries=0` allows unlimited attempts at the console.",
      "Use the default `tries=3`.")
_rule("OLX-096", "crypttab", "low", "Source device referenced by kernel name", "CWE-1188", "",
      "The source uses /dev/sdX or /dev/nvmeXnY — names can change and map the wrong device (e.g. plain-mode swap formatting a data disk).",
      "Use `UUID=` or `/dev/disk/by-id/`; for swap use `/dev/disk/by-partlabel/` with `offset=`.")
_rule("OLX-097", "crypttab", "low", "password-echo enabled", "CWE-549", "T1056",
      "`password-echo=yes` echoes the passphrase while typing (shoulder-surfing, recordings).",
      "Use `password-echo=masked` or `no`.")
_rule("OLX-098", "crypttab", "info", "keyscript in use", "CWE-1059", "",
      "A keyscript supplies the key at boot (Debian initramfs). Its security depends entirely on the script (e.g. passdev reads a keyfile from "
      "removable media).",
      "Review the script and its key source; prefer native systemd token unlocking.")
_rule("OLX-099", "crypttab", "high", "crypttab writable by non-root", "CWE-732", "T1574",
      "/etc/crypttab is group/world-writable — an attacker can redirect devices, set keyscripts or plain-mode swap over a data disk.",
      "`chown root:root /etc/crypttab && chmod 0644 /etc/crypttab`.")
_rule("OLX-100", "crypttab", "medium", "Keyfile on the same disk as the encrypted volume", "CWE-312", "T1552.001",
      "The keyfile is a raw device/partition (or offset region) on the same physical disk as the volume it unlocks.",
      "Store the key on a separate removable token or use FIDO2/TPM2+PIN.")
_rule("OLX-101", "crypttab", "info", "Detached header referenced from crypttab", "CWE-1232", "",
      "`header=` points to a detached LUKS header; see the header advisory.",
      "Keep the header on encrypted/removable media with an offline copy.")
_rule("OLX-102", "crypttab", "info", "TPM2/FIDO2 options in crypttab", "CWE-1188", "",
      "systemd-cryptsetup will try hardware tokens (`tpm2-device=`/`fido2-device=`).",
      "Make sure the token enrollment itself uses PIN/UP (see token findings).")
_rule("OLX-103", "crypttab", "medium", "Duplicate mapping name or source in crypttab", "CWE-1188", "",
      "Two entries share a mapping name or source device; the second wins or fails at boot.",
      "Deduplicate /etc/crypttab entries.")

# ── Layout ─────────────────────────────────────────────────────
_rule("OLX-110", "layout", "high", "Swap is not encrypted", "CWE-311", "T1005",
      "A swap device/file in /etc/fstab is not on dm-crypt. Memory pages — including keys, passwords and decrypted data — are written to disk in "
      "clear.",
      "Use crypttab: `cryptswap /dev/disk/by-partlabel/swap /dev/urandom swap,cipher=aes-xts-plain64,size=512` or put swap on LVM-on-LUKS (or use"
      " zram).")
_rule("OLX-111", "layout", "medium", "Encrypted swap without random key", "CWE-321", "T1005",
      "Swap is mapped through crypttab but with a static keyfile/passphrase instead of /dev/urandom — swap contents survive reboots and share the"
      " key lifetime.",
      "Use `/dev/urandom` with `swap` option (no hibernation) or LUKS-on-swap for hibernation.")
_rule("OLX-112", "layout", "low", "/tmp is not tmpfs nor on an encrypted device", "CWE-311", "T1005",
      "/tmp is a regular on-disk filesystem outside dm-crypt; temporary files (editor swap, decrypted downloads) persist in clear.",
      "Mount tmpfs: `tmpfs /tmp tmpfs defaults,nosuid,nodev,noexec,size=2G 0 0` or `systemctl enable tmp.mount`, or plain-crypt /tmp with a "
      "random key.")
_rule("OLX-113", "layout", "high", "/home is encrypted but root (/) is not", "CWE-311", "T1005",
      "Root is unencrypted while /home is: /var (logs, mail, databases), /etc (keys, Wi-Fi PSKs), swap-file and the boot chain (evil-maid) remain"
      " exposed.",
      "Encrypt the root filesystem (LUKS2 full-disk with only /boot or UKI unencrypted).")
_rule("OLX-114", "layout", "medium", "Root filesystem not on dm-crypt", "CWE-311", "T1005",
      "The root filesystem is not mapped through a crypttab / dm-crypt device.",
      "Plan a full-disk encryption migration (e.g. `cryptsetup reencrypt --encrypt --reduce-device-size 32M`).")
_rule("OLX-115", "layout", "low", "/var or /var/tmp on unencrypted device", "CWE-311", "T1005",
      "A separate /var or /var/tmp filesystem is not encrypted.",
      "Move it into the encrypted volume group.")
_rule("OLX-116", "layout", "info", "discard mount option on encrypted filesystem", "CWE-200", "",
      "Filesystem `discard` only reaches the disk if dm-crypt allows discards; noted for completeness.",
      "Prefer periodic `fstrim.timer` and decide on dm-crypt discards explicitly.")
_rule("OLX-117", "layout", "pass", "/tmp is tmpfs", "", "",
      "/tmp lives in RAM (tmpfs).",
      "No action.")
_rule("OLX-118", "layout", "info", "zram swap only", "CWE-1188", "",
      "Swap is compressed RAM (zram); nothing is written to disk.",
      "No action — note that hibernation is unavailable.")
_rule("OLX-119", "layout", "low", "Unencrypted data filesystem", "CWE-311", "T1005",
      "A persistent data filesystem (not /boot, /boot/efi) is mounted from an unencrypted device while other volumes are encrypted.",
      "Move the data into an encrypted volume.")

# ── Keyfiles ───────────────────────────────────────────────────
_rule("OLX-120", "keyfile", "critical", "Keyfile world-readable", "CWE-732", "T1552.001",
      "Any local user can read the keyfile and unlock the volume (from another machine).",
      "`chmod 0400 KEYFILE && chown root:root KEYFILE` and rotate the key (luksChangeKey).")
_rule("OLX-121", "keyfile", "medium", "Keyfile group-readable", "CWE-732", "T1552.001",
      "Members of the owning group can read the keyfile.",
      "`chmod 0400 KEYFILE`.")
_rule("OLX-122", "keyfile", "high", "Keyfile not owned by root", "CWE-283", "T1552.001",
      "The keyfile is owned by a non-root user who can read, replace or leak it.",
      "`chown root:root KEYFILE` and rotate the key.")
_rule("OLX-123", "keyfile", "high", "Keyfile on unencrypted /boot or EFI partition", "CWE-312", "T1552.001",
      "The keyfile sits in /boot or the ESP which is unencrypted (and FAT on ESP ignores permissions entirely).",
      "Embed the key only in an initramfs stored on encrypted /boot, or drop the keyfile.")
_rule("OLX-124", "keyfile", "info", "Keyfile not found (cannot verify)", "CWE-1059", "",
      "The keyfile path from crypttab does not exist in the audited tree.",
      "Re-run on the live system or with --root pointing to the full image.")
_rule("OLX-125", "keyfile", "low", "Keyfile very small (< 32 bytes)", "CWE-331", "T1110",
      "The keyfile is shorter than 32 bytes — likely a human-chosen string, not random key material.",
      "Generate: `dd if=/dev/urandom of=KEYFILE bs=64 count=1 && chmod 0400 KEYFILE`.")
_rule("OLX-126", "keyfile", "low", "Keyfile directory accessible to others", "CWE-732", "",
      "The directory holding the keyfile is writable or listable by others (key replacement/discovery).",
      "`chmod 0700` the directory.")
_rule("OLX-127", "keyfile", "medium", "initramfs keyfiles with permissive UMASK", "CWE-732", "T1552.001",
      "cryptsetup-initramfs KEYFILE_PATTERN embeds keyfiles in the initramfs but UMASK is not 0077 — the initrd image in /boot is readable by "
      "everyone.",
      "Set `UMASK=0077` in /etc/initramfs-tools/initramfs.conf and regenerate (`update-initramfs -u`).")
_rule("OLX-128", "keyfile", "medium", "Initramfs image world-readable with embedded keys", "CWE-732", "T1552.001",
      "An initrd/initramfs file in /boot is world-readable while keyfiles are embedded.",
      "`chmod 0600 /boot/initrd.img-*` and set UMASK=0077.")
_rule("OLX-129", "keyfile", "info", "Keyfile on removable media / by-id path", "CWE-1188", "",
      "The keyfile is read from a removable device — a reasonable second factor if stored safely.",
      "Keep the token physically separate from the machine.")

# ── Header backups / integrity ─────────────────────────────────
_rule("OLX-130", "header", "info", "No LUKS header backup found", "CWE-1232", "T1485",
      "No header backup was found in the audited tree. A damaged header (first 16 MiB) makes the data unrecoverable.",
      "`cryptsetup luksHeaderBackup DEV --header-backup-file /secure/offline/DEV-hdr.img` and store it offline.")
_rule("OLX-131", "header", "high", "Header backup accessible to non-root", "CWE-732", "T1552.004",
      "A LUKS header backup is group/world-readable. It allows offline brute force and, after a passphrase change, unlocking with the *old* "
      "passphrase forever.",
      "`chmod 0400` / move offline; destroy obsolete backups after passphrase rotation.")
_rule("OLX-132", "header", "info", "No dm-integrity / authenticated encryption", "CWE-353", "T1565.001",
      "Disk encryption is not authenticated: ciphertext can be modified or rolled back undetected (XTS is malleable at 16-byte granularity).",
      "For high-assurance volumes format with `--integrity hmac-sha256` (or aead) or use a filesystem with checksums.")
_rule("OLX-133", "header", "low", "Non-cryptographic integrity tag (crc32/crc32c)", "CWE-328", "T1565.001",
      "dm-integrity uses a CRC; it detects random corruption, not malicious tampering.",
      "Use `--integrity hmac-sha256`.")
_rule("OLX-134", "header", "pass", "Authenticated encryption (dm-integrity)", "", "",
      "Data segment uses cryptographic integrity protection.",
      "No action.")
_rule("OLX-135", "header", "low", "Persistent allow-discards flag in LUKS2 header", "CWE-200", "T1005",
      "The LUKS2 header stores `allow-discards`, enabling TRIM pass-through for every activation.",
      "`cryptsetup refresh --persistent DEV` without `--allow-discards`.")
_rule("OLX-136", "header", "high", "Unencrypted (linear) data segment", "CWE-311", "T1005",
      "A LUKS2 segment of type `linear` (plaintext) exists — typical for an interrupted `reencrypt --encrypt`.",
      "Resume and complete the encryption: `cryptsetup reencrypt --resume-only DEV`.")
_rule("OLX-137", "header", "info", "Performance flags set (no-read/write-workqueue)", "CWE-1188", "",
      "dm-crypt workqueue bypass flags are set; harmless, noted for inventory.",
      "No action.")
_rule("OLX-138", "header", "info", "Detached header stored on unencrypted media", "CWE-312", "T1552.004",
      "A detached header path resides on /boot or another unencrypted filesystem.",
      "Move the detached header to removable or encrypted storage.")

# ── Exposure ───────────────────────────────────────────────────
_rule("OLX-140", "exposure", "critical", "Volume key material present in input", "CWE-312", "T1552.004",
      "The input contains the master/volume key (luksDump --dump-volume-key, dmsetup table --showkeys). Anyone who reads it can decrypt the disk "
      "without a passphrase forever.",
      "Destroy the dump securely; consider the volume key compromised — `cryptsetup reencrypt DEV` to generate a new volume key.")
_rule("OLX-141", "exposure", "low", "luksDump / header export readable by others", "CWE-732", "",
      "A header dump containing salts and digests is group/world-readable.",
      "`chmod 0600` the export.")
_rule("OLX-142", "exposure", "medium", "Passphrase in crypttab password field", "CWE-256", "T1552.001",
      "The third crypttab field is not a path, `none` or `-` — it looks like an inline passphrase.",
      "Replace with a keyfile path or `none` and rotate the passphrase.")

# ── Parser ─────────────────────────────────────────────────────
_rule("OLX-150", "parser", "info", "Input could not be parsed", "CWE-20", "",
      "A file could not be classified or parsed.",
      "Use an explicit input option (--dump, --json, --header, --crypttab, --fstab).")
_rule("OLX-151", "parser", "info", "Internal check error", "CWE-754", "",
      "A check raised an exception; the rest of the audit continued.",
      "Report the evidence string to the maintainer.")
_rule("OLX-152", "parser", "info", "Malformed crypttab/fstab line", "CWE-20", "",
      "A line has too few fields.",
      "Fix the syntax (crypttab: name source key options; fstab: 6 fields).")
_rule("OLX-153", "parser", "info", "Header read truncated", "CWE-20", "",
      "The raw image is shorter than the declared header size.",
      "Provide the complete first 16 MiB of the device.")


def finding(rule_id: str, evidence: str = "", file: str = "", line: int = 0,
            severity: Optional[str] = None, title: Optional[str] = None,
            detail: str = "") -> Dict[str, Any]:
    r = RULES.get(rule_id, {"category": "parser", "severity": "info", "title": rule_id,
                            "cwe": "", "mitre": "", "remediation": "", "description": ""})
    sev = severity or r["severity"]
    if sev not in _SEV_PENALTY:
        sev = "info"
    return {
        "rule": rule_id, "category": r["category"], "severity": sev,
        "title": title or r["title"], "detail": detail or r["description"],
        "fix": r["remediation"], "cwe": r["cwe"], "mitre": r["mitre"],
        "evidence": evidence, "file": file, "line": int(line or 0),
    }

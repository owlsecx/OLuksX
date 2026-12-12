# OLuksX — Linux Disk-Encryption Configuration Auditor
# Audits LUKS / dm-crypt disk encryption off disk and read-only: a raw
# LUKS1/LUKS2 header parser (binary struct), LUKS2 JSON metadata model,
# `cryptsetup luksDump` text parser, and clevis / dmsetup / crypttab /
# fstab parsers. Analyses ciphers, KDF (PBKDF2 vs Argon2) and key slots,
# TPM2 / FIDO2 / clevis bindings, keyfiles, backups, initramfs and plain
# dm-crypt use, maps findings to CWE / MITRE ATT&CK with an A–F grade,
# ships hardened templates and exports TXT / MD / JSON / CSV / SARIF.
# Standard library only.

__version__ = "1.0.0"
__author__  = "khaled.s.haddad"
__website__ = "owlsec.org"
__license__ = "GPL-3.0"

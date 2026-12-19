# Changelog

[简体中文](CHANGELOG.md) · The Chinese edition is authoritative.

## [0.1.0] - 2026-12-17

- Provides conservative single-run authentication, status, read-only portal probing, dry-run, and redacted evidence archives.
- Probes inspect a known portal even when already online. Ordinary duplicate JSONP keys use the last value. Conflicting decision keys invalidate the reply.
- Requires both a verified same-portal redirect and valid offline chkstatus, rechecks evidence before sending a login, and binds each HTTP connection to the selected interface.
- Supports explicit HTTP consent, configuration versioning, independent repeated-failure stops, and cooldowns for repeated successful reconnects.
- Distinguishes a rejected login from a portal acceptance followed by failed internet checks.
- Ships installation, backup, and uninstall scripts. The dedicated non-root service and timer are activated separately after manual verification.
- Ships bilingual documentation and issue templates and Python 3.10/3.12 offline CI configuration. Logs and evidence records omit raw IP and MAC addresses and use ephemeral HMACs for some identifiers.
- Timer activation requires a successful summary less than 24 hours old with a matching configuration fingerprint. Changes to the effective configuration, a missing fingerprint, and expired verification require a fresh check. Status and evidence archives report only whether the fingerprint is present and whether it matches.
- The systemd timer is the sole automatic scheduler. It checks connectivity and logs the result about every two minutes.

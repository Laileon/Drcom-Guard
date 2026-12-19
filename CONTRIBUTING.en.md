# Contributing

[简体中文](CONTRIBUTING.md) · The Chinese edition is authoritative.

This project supports school-authorized Dr.COM eportal web authentication on Linux. Maintenance is best effort. For a new portal, include sanitized root page, chkstatus, and login request structure samples, offline tests, and a record of what you actually verified. Keep passwords, raw logs, and unreviewed bundles out of reports.

Before posting a redacted summary or evidence, open the copy you intend to share, review it manually, and remove exact timestamps and round counts. Check the contents, filenames, manifest, and archive metadata. Structural metadata such as timestamps, exit code distributions, failure stages, and `body_bytes` (response body length in bytes) can reveal maintenance windows and patterns of network instability. Share only the excerpts needed to diagnose the issue. [Security](SECURITY.en.md)

From the repository root, run `PYTHONPATH=src python3 -m unittest discover -s tests -t .` and `python3 -m compileall -q src tests`. Run `sh -n` for every shell script. Update the affected documentation in both languages. Audit repository history before publication when you have access.

For project technical feedback, use the address at the end of the [README](README.en.md).

# Pre-publication checklist

[简体中文](release-checklist.md) · The Chinese edition is authoritative.

This checklist is for authorized maintainers. Deleting or creating a repository, pushing, publishing, and tagging each require a maintainer's decision.

1. Package the reviewed working tree. List the archive contents, for example with `tar -tf SOURCE.tar.gz`. Before importing it into the new repository, check for `.git` files or directories at any depth, as well as local configuration, credentials, backups, evidence, logs, and build outputs.
2. Before the **first commit** in the clean repository, set repository-local `git config --local user.name` and `git config --local user.email`. Use the GitHub noreply address assigned to the account or an address its owner has explicitly approved for publication. The email becomes author or committer metadata. Once public, copies others have saved cannot be recalled, and changing local settings does not change existing commits.
3. Before pushing, review all author and committer identities to be published and scan the working tree with a Gitleaks release that supports `dir`.

   ```sh
   git log --format='%an %ae %cn %ce' | sort -u
   gitleaks dir .
   ```

   Also inspect hidden files, fixtures, and `tests/SELFTEST.md` for phone numbers, student IDs, campus subnets, real portal or personal domains, internal terminology, old paths, and machine names. Keep only approved contact addresses and sanitized test values. A secret scanner may miss internal wording.
4. Confirm that top-level `permissions` in `.github/workflows/ci.yml` contains `contents: read`. After recreating the repository, re-enable **Private vulnerability reporting** on GitHub and verify the private reporting entry under Security. [Security policy](../SECURITY.en.md)
5. Before tagging, run the final release commit and its systemd units overnight. Record the commit, date, duration, and result in the [test matrix](tested-matrix.en.md).

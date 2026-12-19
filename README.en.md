# drcom-guard

[简体中文](README.md) · The Chinese edition is authoritative.

**v0.1.0 — first public release.** This independent Linux tool is unaffiliated with the Dr.COM vendor, schools, and network operators. It supports Dr.COM eportal web authentication. Use your own account only. Before use, check your school's network rules yourself to see whether automated authentication is permitted — that is the user's responsibility, and this tool cannot confirm school policy for you. If your school prohibits it, do not use this tool. Use your school's official process for CAPTCHA, MFA, billing restrictions, 802.1X, or other authentication systems.

The tool is designed to send a single login only when multiple offline signals agree. Backoff and stop markers limit retries. Your school can still restrict or lock your account. One overnight wall-port result applies to the old implementation. An earlier revision of the new implementation completed one controlled login at the same portal. The current safety changes and systemd units need fresh hardware verification. [Tested environments](docs/tested-matrix.en.md)

## Recommended two-step setup wizard

Linux and Python 3.10 or later are required. Supported scheduling requires a running systemd instance. The `--no-systemd` option stages files only. The selected interface needs IPv4, the preferred default route, and a correct system clock. Non-root device binding generally requires Linux kernel 5.7 or later. On older kernels without a vendor backport, grant `CAP_NET_RAW` to the service if needed. [Configuration](docs/failure-playbook.en.md#device-binding-on-older-kernels) After a cold boot on a device without an RTC, check the clock before relying on HTTPS certificate validation.

On the campus network that requires authentication, run this command from a local interactive terminal in the source directory.

```sh
sudo ./packaging/linux/setup.sh
```

1. **Verify the portal.** Setup checks both probes on each IPv4 default-route interface and repeats discovery before confirmation. Open the displayed portal page in your browser, verify the school name, confirm the login host, port, and path independently with your school, then retype the complete host. The Dr.COM format match supplies a candidate. You verify the site's identity. Setup accepts RFC1918 and CGNAT IPv4 addresses by default. If your school uses a DNS name or public IPv4, explicitly pass `--allow-external-portal`. Captive networks can hijack DNS, so prefer a school-verified IP.
2. **Enter credentials and verify.** Enter the account and password twice and check the account suffix. Approve plaintext HTTP risk, file writes, and the single login attempt separately. Setup shows changes and backs up existing configuration and credentials before writing. Stop and disable any existing units before replacing files. Verification runs as the `drcom-guard` service user through the existing dual-evidence, backoff, and stop checks. An active stop, backoff, or insufficient evidence prevents submission. Setup reports the failure category.

When the network is online, setup cannot discover the portal or verify login. Log out yourself on the school's site while setup polls briefly, enter the official address in configuration-only mode, or exit. Use the manual steps below if discovery fails or is ambiguous. The online check in configuration-only mode makes zero login submissions. The wizard requires a person at a local TTY.

Both passing probes mean the internet is reachable. The login chain is verified when the saved `login_success` record, confirmed by both probes after login, matches the effective configuration. Later `online` runs preserve that record. `status --json` reports the boolean as `login_chain_verified`. Replacing credentials through the wizard updates a configuration revision independent of their contents, invalidating the old record. After editing credentials manually, verify the login again. Timer activation defaults to N. If you choose Y, type the confirmation phrase. If the login chain is still unverified, the first offline login will use the credentials and login parameters. The tool sends no notifications. Check `status` after going offline.

## Manual installation fallback

1. Clone the repository or unpack the source archive and enter the project directory. Independently verify the portal host, port, and path with official school IT documentation or support. Probe output is diagnostic evidence.
2. Run the read-only check. JSON can include the local interface and IPv4 address. Replace local identifiers before sharing it.

   ```sh
   PYTHONPATH=src python3 -B -m drcom_guard probe --json
   ```

   | Case | JSON excerpt | Next step |
   | --- | --- | --- |
   | Online | `{"conclusion":"online","confidence":"high"}` | Review chkstatus and portal differences for a known portal. Use official documentation if the portal is unknown. |
   | Portal identified | `{"conclusion":"drcom_eportal_offline","portal_host":"192.0.2.42"}` | Verify the suggested host, port, and path. The sample address is a placeholder. |
   | Unknown | `{"conclusion":"not_drcom_or_unknown","confidence":"low"}` | Check which authentication system your school uses. For `uncertain`, consult `basis` and the troubleshooting guide. |

3. Try your verified configuration before entering credentials or installing system files.

   ```sh
   PYTHONPATH=src python3 -B -m drcom_guard run --dry-run --config ./config.env
   ```

### Install, verify, then schedule

The installer writes under `/etc/drcom-guard`, `/usr/local/lib/drcom-guard`, `/usr/local/bin/drcom-guard`, `/var/lib/drcom-guard`, `/var/log/drcom-guard`, and scheduling units under `/etc/systemd/system`. A system install prepares the dedicated non-root `drcom-guard` account. It owns the plaintext credential file at `/etc/drcom-guard/credentials.env` with mode `0600`. State and log directories use mode `0700`.

```sh
./packaging/linux/install.sh --dry-run
sudo ./packaging/linux/install.sh
sudo -u drcom-guard drcom-guard status --json
sudo -u drcom-guard drcom-guard run --dry-run
```

Installation writes files only. Enter the independently verified portal host when prompted. Leave the interface blank to follow the preferred default route. For a local credential file with mode `0600`, use `--portal-host HOST --interface IFACE --password-file PATH`. [Configuration examples](examples/README.md)

Before the first real login, verify the host, port, and path and explicitly accept the plaintext HTTP risk. People who can observe traffic on the local segment may read credentials. The portal server may log the request URL, including credentials. The client records redirect diagnostics without following the login redirect. Set `HTTP_RISK_ACCEPTED=yes` in `/etc/drcom-guard/config.env` after verifying the destination. After `online` or `dry_run_offline`, explicitly authorize one login with `--yes`.

```sh
sudo -u drcom-guard drcom-guard run --yes
sudo -u drcom-guard drcom-guard probe --json
```

After `online` or `login_success` and another successful dual-probe check, separately authorize the timer. The helper reads `status --json` as the service user. It requires an unstopped instance, a last result of `online` or `login_success`, and a matching configuration fingerprint from a run less than 24 hours ago. If the effective configuration changes or verification expires, run a new regular `run` to write the summary, then check both probes with `probe`. See `last_summary.config_fingerprint_present`, `config_fingerprint_match`, `summary_age_seconds`, and `summary_expired` in `status --json`. It asks for `[y/N]` and accepts `--yes` for explicitly authorized noninteractive use.

Passing the timer checks with `online` verifies only that both probes passed and that the configuration is unchanged. Only `login_success` confirms actual use of the portal host, credentials, and login parameters. If you enable the timer based on `online`, the first offline login will be the first to use those settings. If feasible, log out of the portal in a controlled test and verify one authorized manual login before enabling the timer.

```sh
sudo ./packaging/linux/enable-timer.sh
```

## How it runs, and its limits

- **Scheduled checks.** The systemd timer is the only automatic scheduler. It checks about every two minutes, depending on startup conditions and the previous run's duration. The next check detects and logs an outage, a session eviction, or a session expiry that is still in effect. Backoff and stop state can delay recovery.
- **Privileges and overlap.** Scheduled runs use the dedicated non-root `drcom-guard` user. Manual verification uses the same account and checks. The instance lock rejects overlaps. HTTP consent, dual evidence, backoff, stops, and the flapping cooldown still apply. Logs and `last_summary.trigger_source` in `status --json` report `manual` by default for direct CLI calls and `timer` for scheduled runs.
- **Per-account device limits.** Multiple devices can evict each other's sessions. Verify the school's limit before scheduling independent instances on the same account.

## Hand it to your Agent

> Read AGENTS.md and this README, then explain the plan, effects, and risks. Wait for my approval before running probe. Reading the documentation grants no permission to run commands. Ask separately before using sudo, writing configuration, sending a real login, or enabling the timer. I will enter credentials locally and keep my password out of chat.

## Stop, upgrade, and uninstall

- Run `sudo systemctl disable --now drcom-guard.timer` to stop scheduling and `sudo systemctl stop drcom-guard.service` to stop any in-progress timer run. Do both before reinstalling.
- Upgrades print a backup path under `/etc/drcom-guard/backup-*`. If an upgrade fails, restore the previous program and units yourself, restore configuration with mode `0644`, and restore credentials with mode `0600` and ownership matching the previous runtime user. Reload unit definitions if needed. Verify the restored version and authorize activation separately. The upgrade requires fresh acknowledgment of HTTP risk.
- `sudo ./packaging/linux/uninstall.sh` stops scheduling and removes installed code and units. It keeps the service account, configuration, credentials, backups, state, and logs. `--purge` removes only the default configuration, state, and log paths. Review custom `STATE_DIR` and `LOG_DIR` separately.

## Decision rules and diagnostics

Use `CONFIG_VERSION=1` in new configuration. Files without a version are read as v1. Back up old configuration before adding the field. Newer formats fail with `unsupported_CONFIG_VERSION`. Use the [sample configuration](examples/config.example.env) as a reference for portal overrides. Each HTTP connection is bound to the selected interface and source IPv4. An unverified interface binding blocks login.

A verified same-portal redirect and a valid integer chkstatus `result=0` are both required. Single-signal portals remain `uncertain`. An unfamiliar redirect, certificate failure, or conflicting probes blocks login. After recording diagnostics, the client rechecks the interface, both probes, and chkstatus before submitting. Each instance has a separate state directory and lock.

Backoff is persisted before login in stages of 60, 120, 300, and 900 seconds. The displayed remainder is capped at 900 seconds if the clock rolls back. Five consecutive attempts without confirmed success stop further submissions. By default, three successful reconnects within 600 seconds trigger a 900-second cooldown that survives an online round. Configure `FLAP_WINDOW_SECONDS` (60–3600) and `FLAP_THRESHOLD` (2–10). The same account on multiple devices can cause repeated mutual disconnections. Stop duplicate schedules and consult school IT.

| Exit | Result |
| --- | --- |
| 0 / 10 | Online or command succeeded / login and both rechecks succeeded |
| 20 / 21 | Network or interface unavailable / insufficient evidence or unknown portal |
| 22 | `login_failed`, or `authenticated_unreachable` when the portal accepted login but internet rechecks did not confirm access |
| 23 / 24 / 25 | Stopped / configuration or I/O error / instance busy |
| 26 | `dry_run_offline` or `login_deferred`, distinguished by `result` |

Check `status --json` for the stop reason, consecutive failures, and backoff. Follow [troubleshooting](docs/failure-playbook.en.md) before clearing a stop. The bundle below has mode `0600` and includes the latest log, available round evidence, status, and manifest.

```sh
sudo -u drcom-guard drcom-guard evidence --bundle /var/lib/drcom-guard/diagnostic.tar.gz
```

New records omit credentials, cookie values, raw MACs, interface names, and IP addresses. Some identifiers use an ephemeral HMAC with a fresh random key for each round. These values can be correlated only within evidence from the same round. They cannot be compared across rounds or used to check guesses about the original values offline. The key is never written to disk or exported. Debug output must never include the key. Older records may still include addresses or old digests. Review each bundle manually and remove exact timestamps and round counts before sharing. [Security](SECURITY.en.md) · [Portal profiles](docs/portal-profiles.en.md)

With setuptools and wheel already available, optionally install the Python package from this checkout using `python3 -m pip install --no-index --no-deps --no-build-isolation .`. [Contributing](CONTRIBUTING.en.md) · [Release checklist](docs/release-checklist.en.md) · [Offline tests](tests/SELFTEST.md)

Documentation by Laileon (laiyang.9090@gmail.com). This address is for project technical feedback. Emergency support and operations are outside scope.

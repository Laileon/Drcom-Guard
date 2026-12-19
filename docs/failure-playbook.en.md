# Troubleshooting

[简体中文](failure-playbook.md) · The Chinese edition is authoritative.

Start with `sudo -u drcom-guard drcom-guard status --json`. Export evidence to a private path writable by the runtime user.

Before sharing a redacted summary or evidence, review the copy manually and remove exact timestamps and round counts. Ephemeral HMAC values can be correlated only within evidence from the same round. Metadata such as timing, exit outcomes, and failure stages can still reveal maintenance windows and patterns of network instability. [Security](../SECURITY.en.md) · [Contributing](../CONTRIBUTING.en.md)

| Symptom | Where to look and what to do |
| --- | --- |
| Both probes time out, or one probe is slow | Review probe timings, transport errors, DNS and the default route. Require both expected online responses. |
| Foreign redirect or a retired form path | Independently verify the official portal and the request used by its current frontend. Keep old form parameters as diagnostic evidence. |
| `missing_portal_redirect` or `missing_chkstatus_offline` | Read the `probe` and `chkstatus` log phases. Check for an official same-portal redirect and a complete `dr1002(...)` with integer `result=0`. Ordinary duplicate JSON keys use the last value. Conflicting result values invalidate the reply. A single signal never authorizes a login. |
| `interface_route_mismatch`, `route_unverified`, or `network_changed` | Check cable, selected interface, IPv4, preferred default route, and whether the kernel permits socket binding. Another port, including USB Ethernet, can take over the default route. |
| `tls_certificate` | Check the clock and certificate. Devices without an RTC may need time synchronization after a cold boot. Keep certificate validation enabled. |
| HTTP 200 or `authenticated_unreachable` | Inspect `login.json` for a valid JSONP result and `recheck.json` for external access. Conflicting login `result` or `ret_code` values invalidate the response. An accepted login can coexist with an upstream outage. |
| `stop_password` or `stop_account` | Correct credentials locally. Mode must be `0600`, owned by the user running the tool. For installed instances that user is `drcom-guard`. |
| `stop_repeated_failures` | Five attempts did not confirm success. Stop the timer and service. Inspect the cause before authorizing deletion of `stop` and `attempts.json` by the runtime user. Retain `retry` and wait for it to expire. |
| Backoff or `flapping` | Status and logs show the remaining cooldown. Stop duplicate schedules and check whether other devices share the account. Let the cooldown expire. |
| Service shows failed | A single run can fail with exit 22, 23, or 24 while the timer remains scheduled. Check `systemctl status drcom-guard.timer` and `systemctl list-timers drcom-guard.timer`. |

Use `sudo -u drcom-guard drcom-guard status` to see the stop reason, timestamp, and suggested recovery command. Disable scheduling, resolve the cause, and obtain consent before clearing a stop. Clear both `stop` and `attempts.json` after repeated failures, or the next attempt will stop again. Keep `retry` and wait for the backoff to expire. A wall-clock rollback may cause an extra flapping cooldown. For a custom instance, use its own private state directory.

Systemd still treats exit 21 as success, even for uncertain results such as `route_unverified` and `tls_certificate`. Check `last_summary` in `status --json` and inspect `journalctl -u drcom-guard.service`. Exit 23 marks the service failed and makes it visible in `systemctl --failed`. Check the timer separately.

## Device binding on older kernels

On Linux kernels older than 5.7 without a vendor backport, the service user may be unable to set `SO_BINDTODEVICE`. The guard stops before submitting credentials. Prefer upgrading the kernel. If necessary and approved by the administrator, use `sudo systemctl edit drcom-guard.service` to add a drop-in with only the required capability:

```ini
[Service]
AmbientCapabilities=CAP_NET_RAW
CapabilityBoundingSet=CAP_NET_RAW
```

This expands the service's privileges. Save the drop-in and run `sudo systemctl daemon-reload`. After verifying the portal and the plaintext HTTP risk and obtaining authorization for one real login, test through the service. Running the CLI with `sudo -u drcom-guard` does not inherit the capability assigned by systemd.

```sh
sudo systemctl start drcom-guard.service
sudo journalctl -u drcom-guard.service -n 30 --no-pager
```

## Timer activation requires fresh verification

Check the current configuration and system clock if the last successful summary has no fingerprint, the fingerprint differs, at least 24 hours have passed, or the clock has moved back before verification. Perform an authorized regular `run` as the service user, then recheck both probes with `probe`. Before enabling the timer, confirm `last_summary.config_fingerprint_present=true`, `config_fingerprint_match=true`, and `summary_expired=false` in `status --json`.

Passing the timer checks with `online` verifies only that both probes passed and that the configuration is unchanged. Only `login_success` confirms actual use of the portal host, credentials, and login parameters. If you enable the timer based on `online`, the first offline login will be the first to use those settings. If feasible, log out of the portal in a controlled test and verify one authorized manual login before enabling the timer.

## Timer did not run as expected

Use `systemctl status drcom-guard.timer` to check the timer and `journalctl -u drcom-guard.service` to review the latest run. The timer runs about every two minutes, and the duration of the previous run can affect the next start time. Exit 25 means another run holds the instance lock. Check again after the next scheduled run.

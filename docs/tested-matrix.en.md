# Tested environments

[简体中文](tested-matrix.md) · The Chinese edition is authoritative.

| Date | Same anonymized Dr.COM eportal sample | Commit | Duration | Observed result |
| --- | --- | --- | --- | --- |
| 2026-12-16 | Old implementation | Unrecorded | Overnight, exact duration unrecorded | The wall connection stayed online overnight. |
| 2026-12-17 | Earlier v0.1.0 one-shot test | Unrecorded | About 10 seconds offline during a manual run | chkstatus and all root fields passed validation, both probes showed online, and dry-run sent no login. A manual run after a controlled logout returned one `login_success`. |
| Night of 2026-12-17 | Intermediate revision | Unrecorded | Unavailable | The overnight observation used the timer-only revision. The available record has no verifiable completion result. |
| 2026-12-18 to 2026-12-19 | Overnight run of the previous revision (M1–M3) | Unrecorded | 2026-12-18 11:40 to 2026-12-19 08:58 (CST), about 21 hours 18 minutes | One controlled real login returned `login_success` (submitted=1) before the timer was enabled. The 635 overnight cycles included 618 online and 17 uncertain, with 0 submissions in total, a maximum cycle gap of 130 seconds, and no failed units. Every uncertain cycle submitted nothing and was followed by a return to online. There was no natural disconnect overnight, so natural re-login was not newly demonstrated. |
| Unrecorded | Short on-device test of the wizard revision | Unrecorded | One controlled login and the next 5 cycles | One controlled real login returned `login_success` (`submitted=1`). The next 5 cycles all returned `online`, with zero submissions. |

The wizard revision has no overnight test record. The 635 overnight cycles belong solely to the previous revision (M1–M3). Sanitized test reports are welcome.

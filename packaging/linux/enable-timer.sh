#!/bin/sh
# 通过配置核验和用户确认后启用 timer。
set -eu
case "${1-}" in
    --help)
        printf '%s\n' '用法 / Usage: enable-timer.sh [--yes]'
        exit 0 ;;
    --yes) [ "$#" -eq 1 ] || exit 2 ;;
    '')
        printf '%s' '已完成单次核验并启用 timer？ / Verified one manual run and enable the timer? [y/N] '
        IFS= read -r answer || exit 1
        case "$answer" in y|Y) ;; *) exit 1 ;; esac ;;
    *) exit 2 ;;
esac
if [ "$(id -u)" != 0 ]; then
    printf '%s\n' '启用需要管理员权限 / Root is required to enable the timer.' >&2
    exit 1
fi
# 状态文件属于运行用户，指纹与有效期由同一份 Python 实现核对。
if ! status_json=$(runuser -u drcom-guard -- /usr/local/bin/drcom-guard status --json); then
    printf '%s\n' '无法读取核验状态，请先检查配置与 status。 / Cannot read verification status. Check the config and status first.' >&2
    exit 1
fi
printf '%s\n' "$status_json" | /usr/bin/python3 -I -B -c '
import json
import sys

def reject(reason):
    sys.exit(reason + "\n请先手动 run 和 probe 核验当前配置，再启用 timer。 / Verify the current configuration with a manual run and probe before enabling the timer.")

try:
    status = json.load(sys.stdin)
except ValueError:
    reject("核验状态格式无效。 / Verification status is invalid.")
if not isinstance(status, dict) or status.get("stopped") is not False:
    reject("实例已停机或无法确认停机状态，请先查 status。 / The instance is stopped or its stop state is unknown. Check status first.")
summary = status.get("last_summary")
if not isinstance(summary, dict) or summary.get("result") not in ("online", "login_success"):
    reject("最近一轮未成功核验。 / The latest run did not verify connectivity.")
if summary.get("config_fingerprint_present") is not True:
    reject("最近的成功摘要缺少配置指纹。 / The last successful summary has no configuration fingerprint.")
if status.get("config_fingerprint_match") is False:
    reject("当前配置与已核验配置不一致。 / The current configuration differs from the verified configuration.")
if status.get("config_fingerprint_match") is not True:
    reject("无法核对当前配置的指纹。 / Cannot verify the current configuration fingerprint.")
if status.get("summary_expired") is not False:
    reject("最近核验已满 24 小时，或核验时间无法确认。 / The verification is at least 24 hours old, or its time cannot be verified.")
if summary["result"] == "online":
    print(
        "警告：online 仅核验双探针在线和配置未变，登录链路未验证。首次离线登录才会使用门户主机、凭据和登录参数，工具不做通知，请在断网后查看 status。 / "
        "Warning: online verifies only that both probes passed and the configuration is unchanged. "
        "The first offline login uses the portal host, credentials, and login parameters for the first time. "
        "Login is unverified and there are no notifications. Check status after going offline.",
        file=sys.stderr,
    )
'
systemctl daemon-reload
systemctl enable --now drcom-guard.timer

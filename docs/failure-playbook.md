# 失败手册

[English](failure-playbook.en.md) · 简体中文为权威版

先运行 `sudo -u drcom-guard drcom-guard status --json` 查看停机、退避和最近摘要。有记录时运行 `sudo -u drcom-guard drcom-guard evidence --bundle diagnostic.tar.gz`，结合最近的日志与证据定位层级。临时手动实例使用当初运行时的 `--config`、`--state-dir` 和 `--log-dir`。查看新一轮网络情况时可运行 `probe --json`。

分享脱敏摘要或证据前，人工核对拟分享的副本，去掉精确时间戳与轮次计数。临时 HMAC 只支持同轮证据内的关联，时间、退出结果与失败阶段等元数据仍可能暴露运维窗口与网络抖动规律。 [安全说明](../SECURITY.md) · [贡献说明](../CONTRIBUTING.md)

| 症状 | 卡在哪层 | 下一步 | 避免操作 |
| --- | --- | --- | --- |
| 两组探针超时，门户似乎可访问 | 探针传输没有提供明确离线证据 | 查看各探针 `transport_error` 与 chkstatus。核对本地 DNS、默认路由与上游链路，网络稳定后再 probe。 | 避免把双超时当作需要登录。 |
| 登录端点返回 HTTP 200，仍出不了网 | 登录 JSONP 或登录后的双探针复测 | 从证据包核对 `login.json` 的 `result_success` 与 `recheck.json`。核对回调、`result` 或 `ret_code` 的重复值是否冲突，以及上游网络。 | 避免凭 HTTP 200 宣告成功。 |
| 根页有旧表单路径，登录接口实际已迁走 | 档案与门户前端接口 | 核对现用前端发起的请求，确认主机、端口、现代路径和参数。保存已脱敏的差异。 | 避免把 `authloginpath` 直接填进 `LOGIN_PATH`。 |
| 总有一组探针慢或正文不匹配 | 单个预期端点或线路质量 | 看各自的 `time_total`、状态码和正文完整性。确认两个不同主机的稳定期望后，备份并调整配置。 | 避免降低双探针的成功条件或无限延长超时。 |
| 密码错误后出现 `stopped=1` | 凭据和停机保护 | 先核对 `stop.reason`，由用户在本地修正账号、后缀或密码。确认原因已移除后，经用户确认才删除状态目录的 `stop`，保留原退避。 | 避免盲试密码、贴凭据或直接清空状态目录。 |
| 探针被重定向到陌生主机或返回多个 Location | 门户归属和重定向校验 | 比对 probe 中发现与配置的主机，核实是否换了认证系统。仅在门户前端确认后更新配置。 | 避免跟随陌生 URL 带上账号或密码。 |
| 断电恢复后返回 `network_not_ready` | 网卡地址或 IPv4 默认路由尚未就绪 | 检查网线、接口、DHCP IPv4 地址和默认路由。恢复后先 probe。 | 避免把早期启动的网络缺失当成凭据故障。 |
| chkstatus 返回 HTML、回调不同或 result 格式异常 | 门户状态接口与档案解析 | 核实 HTTP 200、完整 `dr1002(...)` 和整数 `result`。普通重复键取后值，重复的 `result` 值须一致。提交经复查的脱敏差异。 | 避免把字符串、布尔值、冲突的 `result` 或截断正文视作离线。 |
| `login_deferred` 或 `backoff_seconds` 大于零 | 退避保护生效 | 核对剩余时间和最近一次失败证据，到期后按受控流程判断。 | 避免通过删除 `retry` 或频繁重启强行补交。 |

| 症状 | 看哪里与下一步 |
| --- | --- |
| `detail=missing_portal_redirect` 或 `missing_chkstatus_offline` | 回看本轮日志的 `phase=probe` 和 `phase=chkstatus`。分别确认是否缺同门户重定向、严格 JSONP 或整数 0。独立核对学校网络与前端参数，单信号保持不提交。 |
| `interface_route_mismatch`、`route_unverified`、`network_changed` | 核对所选网卡 IPv4、默认路由、插线位置和内核是否允许绑定接口。盒子两个网口时尤其检查默认路由是否被另一口接管。 |
| `tls_certificate` | 核对系统时间与证书。无 RTC 主机冷启动后先等校时。保留证书校验。 |
| `authenticated_unreachable` | 从 `login.json` 核对认证应答，再查看 `recheck.json` 诊断外网、DNS 或探针问题。与门户拒绝登录分开排查。 |
| `stop_repeated_failures` | 已累计五次未确认成功。先停止 timer 与 service，查看最近日志。纠正原因后，如用户同意恢复，用服务用户删除默认状态目录的 `stop` 和 `attempts.json`。保留 `retry`，等待已有退避到期。账号或密码停机通常只需解除 `stop`。 |
| `backoff_reason=flapping` | 状态和日志给出剩余冷却。检查是否同账号多设备互相顶下线，先停止重复调度，等冷却结束再核验。 |
| 凭据权限错误 | 安装实例的 `credentials.env` 属主应为 `drcom-guard`、权限 `0600`。手动实例则与实际运行用户一致。 |
| service 显示 failed | 单轮退出 22、23 或 24 会使 service failed。单独检查 `systemctl status drcom-guard.timer` 与 `systemctl list-timers drcom-guard.timer` 判断定时器状态。 |

默认实例可用 `sudo -u drcom-guard drcom-guard status` 查停机原因、时间和恢复命令。核实原因、停用调度并经用户确认后，按提示操作。普通停机清除 `stop`，连续失败熔断须同时清除 `attempts.json`，否则只删 `stop` 后会再度熔断。保留 `retry` 并等待退避到期。墙钟往回调可能多触发一次 flapping 冷却。诊断包请写到运行用户可写的私有目录。

退出 21 在 systemd 中仍算成功。即使 `route_unverified`、`tls_certificate` 等证据不足出现，单元也可能显示成功（绿色）。请核对 `status --json` 的 `last_summary` 及 `journalctl -u drcom-guard.service`。退出 23 会使 service 进入失败状态，可用 `systemctl --failed` 查到。定时器状态须单独检查。

## 旧内核绑定网卡

Linux 内核早于 5.7 且厂商未回移植非 root 网卡绑定能力时，专用用户可能无法设置 `SO_BINDTODEVICE`，认证会在提交前停止。优先升级内核。确有需要且经管理员确认时，在 `sudo systemctl edit drcom-guard.service` 打开的 drop-in 中仅授权所需 capability：

```ini
[Service]
AmbientCapabilities=CAP_NET_RAW
CapabilityBoundingSet=CAP_NET_RAW
```

赋权扩大此 service 的权限。保存后执行 `sudo systemctl daemon-reload`。做好门户和 HTTP 风险核对、获得单次真实提交授权后，通过以下方式验证。能力由 systemd 授予，`sudo -u drcom-guard` 不会带上 drop-in 的能力。

```sh
sudo systemctl start drcom-guard.service
sudo journalctl -u drcom-guard.service -n 30 --no-pager
```

## 启用 timer 时要求重新核验

如果最近的成功摘要缺少指纹、配置指纹不匹配、距核验已满 24 小时，或系统时间回拨至核验时间之前，请先核对当前配置和系统时间。用服务用户执行获准的普通 `run`，随后用 `probe` 复查双探针。再次启用前，用 `status --json` 确认 `last_summary.config_fingerprint_present=true`、`config_fingerprint_match=true` 和 `summary_expired=false`。

以 `online` 通过启用核验只证明双探针在线、配置未变。只有 `login_success` 才能确认实际用过门户主机、凭据和登录参数。若以 `online` 启用，第一次离线登录才会实际用到这些值。条件允许时，启用前受控注销门户会话并获准手动验证一次登录，更稳妥。

## timer 未按时运行

用 `systemctl status drcom-guard.timer` 检查 timer 状态，用 `journalctl -u drcom-guard.service` 查看最近一轮。timer 通常约两分钟探测一轮，上轮运行时长会影响下一轮的时间。退出 25 表示已有轮次持有同一实例锁，可等下一轮再查看。

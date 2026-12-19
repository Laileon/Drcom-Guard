# drcom-guard

[English](README.en.md) · 简体中文为权威版

**v0.1.0 首个公开版本**。这是 Linux 上的独立工具，与 Dr.COM 厂商、高校或运营商无关联。仅面向 Dr.COM eportal 网页认证。只使用本人账号。使用前请自行确认学校网络管理规定是否允许自动认证——这是使用者的责任，本工具无法替你确认学校政策；校方禁止时不要使用。遇到验证码、MFA、计费限制、802.1X 或其他认证平台时，请使用校方提供的流程。

工具的设计是在多项离线证据一致后才提交一次登录。退避和停机限制了重试次数，校方仍可限制或锁定账号。旧实现有一条墙口过夜记录，新实现的前一版曾在同一门户完成单次登录。当前安全逻辑和 systemd 单元仍需最终真机复验。 [实测范围](docs/tested-matrix.md)

## 首选两步安装向导

需要 Linux、Python ≥3.10 和正常运行的 systemd（用于受支持的自动调度）。`--no-systemd` 可只准备文件，非 systemd 系统的调度不在支持范围内。网卡需有 IPv4、选中默认路由和正确系统时间。专用非 root 用户绑定网卡通常需要 Linux 内核 ≥5.7。更早的内核若未回移植该能力，可为 service 单独授予 `CAP_NET_RAW`。 [配置方法](docs/failure-playbook.md#旧内核绑定网卡)无 RTC 的盒子冷启动后先核对时间，时钟回退可能使 HTTPS 探针证书校验失败。

在需要认证的校园网内，进入源码目录，从本地交互终端运行下面的命令。

```sh
sudo ./packaging/linux/setup.sh
```

1. **核对门户。** 向导逐一对有 IPv4 默认路由的出口执行双探针，要求候选一致，并在确认前复测。用浏览器打开提示的门户页面，核对学校名称，并从学校官方渠道独立确认登录主机、端口和路径，再重新键入完整主机。Dr.COM 格式匹配只提供候选，核对由用户完成。默认接受 RFC1918 和 CGNAT IPv4。学校确实使用域名或公网 IPv4 时可显式传 `--allow-external-portal`。离线时 DNS 可能被劫持，优先使用学校确认的 IP。
2. **填写凭据并核验。** 在终端输入账号与密码各两次，核对账号后缀，分别确认明文 HTTP 风险、写文件和单次验登。文件写入前会显示变更并备份旧配置与凭据，已有调度须先停用。验登以 `drcom-guard` 服务用户运行，沿用双证据、退避和熔断。停机、退避或证据不足时零提交，失败按类别报告。

已在线时无法自动发现门户或验证登录。可以自行在学校页面登出并让向导短时只读轮询、填写官方地址进入仅配置模式，或退出。自动发现失败或有歧义时按下方的手动步骤核对。仅配置模式的在线核验零提交。向导只接受人类在本地 TTY 输入。

「上网正常」表示双探针在线。「登录链路已验证」表示本地保存了复探确认的 `login_success` 记录，且记录与当前生效配置匹配。后续 `online` 轮次保留此记录。`status --json` 用 `login_chain_verified` 报告这个布尔值。向导更换凭据会更新与凭据内容无关的配置修订标识，使旧记录失效。手动修改凭据后请重新验登。启用 timer 默认选 N，选 Y 还须键入确认语。若登录链路尚未验证，凭据和登录参数会在首次离线登录时使用。工具无通知，请在断网后查看 `status`。

## 手动安装回退

1. 克隆仓库或解压源码包，进入项目目录。经学校 IT 官网、官方文档或支持渠道独立核对门户主机、端口和路径。探测结果只能帮助诊断。
2. 先执行只读诊断。JSON 包含本地网卡和 IPv4，分享前请替换本地标识。

   ```sh
   PYTHONPATH=src python3 -B -m drcom_guard probe --json
   ```

   参考以下三个输出片段，完整报告还有 `basis`、`chkstatus` 和 `profile_differences`。

   | 场景 | JSON 片段 | 后续 |
   | --- | --- | --- |
   | 已在线 | `{"conclusion":"online","confidence":"high"}` | 有已知门户时核对 chkstatus 和根页差异。没有门户证据时请查官方资料。 |
   | 识别门户 | `{"conclusion":"drcom_eportal_offline","portal_host":"192.0.2.42"}` | 核对候选字段，特别是主机、登录端口和路径。示例地址是占位值。 |
   | 未知 | `{"conclusion":"not_drcom_or_unknown","confidence":"low"}` | 查学校认证类型。若为 `uncertain`，按依据和失败手册排查。 |

3. 可在落盘安装前，使用已生成的普通配置试跑。试跑无需凭据。安装后用下文的服务账号命令获得同样判定。

   ```sh
   PYTHONPATH=src python3 -B -m drcom_guard run --dry-run --config ./config.env
   ```

### 分步安装和验证

先看安装计划。安装写入 `/etc/drcom-guard`、`/usr/local/lib/drcom-guard`、`/usr/local/bin/drcom-guard`、`/var/lib/drcom-guard`、`/var/log/drcom-guard` 与 `/etc/systemd/system` 下的调度单元。正式安装会准备专用非 root 账号 `drcom-guard`。凭据是明文文件 `/etc/drcom-guard/credentials.env`，属主为这个账号，权限 `0600`。配置文件由管理员维护，状态和日志目录权限 `0700`。

```sh
./packaging/linux/install.sh --dry-run
sudo ./packaging/linux/install.sh
sudo -u drcom-guard drcom-guard status --json
sudo -u drcom-guard drcom-guard run --dry-run
```

安装只落文件。交互时门户主机必填，网卡可留空跟随默认路由。也可用 `--portal-host HOST --interface IFACE --password-file PATH`，其中 `PATH` 指向用户本地填好的 `0600` 文件。源码用法和引号边界见 [配置与凭据示例](examples/README.md)。

首次真实登录前，用户须独立核对主机、端口和路径，确认接受明文 HTTP 风险，再在 `/etc/drcom-guard/config.env` 中设 `HTTP_RISK_ACCEPTED=yes`。同网段可观察流量的人可能看到凭据，门户服务端也可能记录带凭据的请求 URL。客户端对登录响应的重定向只记脱敏信息。试跑结果为 `online` 或 `dry_run_offline`，且已确认这一轮可以提交时，再执行：

```sh
sudo -u drcom-guard drcom-guard run --yes
sudo -u drcom-guard drcom-guard probe --json
```

单轮为 `online` 或 `login_success` 且随后双探针均在线时，才单独确认启用 timer。启用脚本读取服务用户的 `status --json`，要求未停机，且 `last_summary.result` 为 `online` 或 `login_success`，摘要的配置指纹与当前生效配置一致，核验距今不足 24 小时。改动生效配置或摘要过期后，先用普通 `run` 重新核验并写入摘要，再用 `probe` 复查双探针。可在 `status --json` 查看 `last_summary.config_fingerprint_present`、`config_fingerprint_match`、`summary_age_seconds` 和 `summary_expired`。脚本默认询问 `[y/N]`，已获授权的非交互调用可显式传 `--yes`。

以 `online` 通过启用核验只证明双探针在线、配置未变。只有 `login_success` 才能确认实际用过门户主机、凭据和登录参数。若以 `online` 启用，这些值要到第一次离线登录时才会实际用到。启用前若能受控注销门户会话并获准手动验证一次登录，更稳妥。

```sh
sudo ./packaging/linux/enable-timer.sh
```

## 运行方式与边界

- **定时探测**。systemd timer 是唯一的自动调度，通常约两分钟探测一轮，具体时点受启动条件和上轮时长影响。持续离线、被顶下线或会话到期，最迟在下一轮探测时发现并写日志。退避与停机会影响实际恢复时间。
- **权限和并发**。定时单元以专用非 root 用户 `drcom-guard` 运行，手动核验使用同一账号和判定链。重叠的轮次由实例锁挡住。HTTP 风险确认、双证据、退避、熔断和 flapping 冷却都照常。摘要、日志和 `status --json` 的 `last_summary.trigger_source` 记录来源，直接运行 CLI 默认为 `manual`，定时单元标为 `timer`。
- **同账号设备数**。设备超过上限可能互相顶下线。先核实校方限制，避免多台设备用同一账号独立调度。

## 交给你的 Agent

> 请先读 AGENTS.md 和 README，向我汇报安装计划、影响和风险，等我确认后再运行 probe。读完文档不要自动执行命令。使用 sudo、写配置、真实登录和启用 timer 分别确认。凭据由我在本地填写，密码不进聊天。

## 停止、升级和卸载

- 停止调度用 `sudo systemctl disable --now drcom-guard.timer`，再用 `sudo systemctl stop drcom-guard.service` 停止正在运行的一轮。重装前先完成这两步。
- 升级输出 `/etc/drcom-guard/backup-*` 备份路径。发生失败时，旧调度保持其已核对的停用状态。手动恢复旧版本程序和单元，再从备份恢复配置为 `0644`、凭据为 `0600` 且属主与旧运行用户一致。需要时重新执行 `systemctl daemon-reload`，核验后单独决定是否启用。升级会重新要求 HTTP 风险确认。
- `sudo ./packaging/linux/uninstall.sh` 停用调度并移除程序和单元，保留专用账号、配置、凭据、备份、状态和日志。`--purge` 只清默认配置、状态、日志路径及其中的备份。自定义 `STATE_DIR`、`LOG_DIR` 需另行处理。

## 配置和判定

[普通配置示例](examples/config.example.env) 和 [凭据示例](examples/credentials.example.env) 使用 `KEY=value`。配置格式为 `CONFIG_VERSION=1`，缺版本的旧配置按 v1 兼容。手动迁移时可先备份，再补 `CONFIG_VERSION=1`。高版本报 `unsupported_CONFIG_VERSION`。如需覆盖 `LOGIN_PORT`、`LOGIN_PATH`、AC 参数或运营商后缀，请以校方确认的接口为准。选中网卡必须是默认路由出口，每个 HTTP 连接均绑定源地址和接口。无法核实绑定时停止提交。

默认同时要求同一已核实门户的重定向和有效 chkstatus 整数 `result=0`。任一单信号门户会报告 `uncertain`，证书失败、陌生重定向或探针冲突也不会提交。记录诊断后，提交前重新读取接口身份、重跑双探针与 chkstatus，并再次核对接口。一个实例用独立状态目录和锁。

退避在提交前推进并落盘，档位为 60、120、300、900 秒，墙钟回拨时报告剩余最多 900 秒。连续五次未确认成功（含提交后中断）会停机。默认 600 秒内三次确认重登成功触发 900 秒冷却，在线轮次也保留这段冷却。可调 `FLAP_WINDOW_SECONDS`（60–3600）和 `FLAP_THRESHOLD`（2–10）。同账号多设备可能互相顶下线，先停止重复调度并咨询学校，避免登录风暴。

| 退出码 | 结果 |
| --- | --- |
| 0 / 10 | 在线或命令成功 / 登录和外网复测均成功 |
| 20 / 21 | 网络或接口未就绪 / 证据不足或门户未知 |
| 22 | `login_failed`，或门户应答成功但双探针未确认外网的 `authenticated_unreachable` |
| 23 / 24 / 25 | 已停机 / 配置或 I/O 错误 / 实例正运行 |
| 26 | `dry_run_offline` 或 `login_deferred`，用 `result` 区分 |

使用 `status --json` 查看停机原因、连续失败数和剩余冷却。恢复按 [失败手册](docs/failure-playbook.md) 操作。证据包命令示例：

```sh
sudo -u drcom-guard drcom-guard evidence --bundle /var/lib/drcom-guard/diagnostic.tar.gz
```

归档权限 `0600`，包含最近日志、可用的单轮记录、状态与清单。新记录不保存凭据、Cookie 值、原始 MAC、网卡名或 IP。部分标识用每轮随机生成的密钥做临时 HMAC，只能在同轮证据内关联，跨轮不可比对，也不能用打码值离线比对猜测的原值。密钥不落盘、不导出，调试输出不得带密钥。历史记录可能仍含地址或旧摘要值。分享前请人工检查，去掉精确时间戳和轮次计数。 [安全说明](SECURITY.md) · [门户档案](docs/portal-profiles.md)

需要本地 Python 入口时，已备好 setuptools 和 wheel 的环境可在仓库目录执行 `python3 -m pip install --no-index --no-deps --no-build-isolation .`。见 [贡献说明](CONTRIBUTING.md)、[发布清单](docs/release-checklist.md) 和 [自测](tests/SELFTEST.md)。

文档署名为 Laileon（laiyang.9090@gmail.com）。该邮箱仅接收项目技术反馈，紧急代维不在支持范围内。

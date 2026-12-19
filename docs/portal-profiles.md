# 门户档案

[English](portal-profiles.en.md) · 简体中文为权威版

随包的 `src/drcom_guard/profiles/drcom-eportal.json` 记录已经有样本支持的 Dr.COM eportal 档案。

| 字段 | 含义 |
| --- | --- |
| `description` | 档案适用的门户。 |
| `login_port`、`login_path`、`login_callback` | 实际登录 GET 的端口、路径和 JSONP 回调。 |
| `login_method`、`js_version`、`terminal_type`、`lang` | 现用前端登录请求中经核实的固定参数。 |
| `chkstatus_path`、`chkstatus_callback` | 状态查询路径与精确的 JSONP 回调。 |
| `success_marker`、`failure_marker` | 根页声明的辅助页面标记。登录成功由 JSONP 与双探针复测判定。 |
| `root_fields` | 根页已知的 loadConfig 字段字面量。旧表单值只提供诊断线索。 |
| `known_paths`、`known_fields`、`known_titles` | 诊断跟踪与脱敏记录的允许项。登录路径不会被当成诊断跳转跟随。 |

`probe --json` 的 `matched` 表示根页字面量符合档案，`unrecognized` 表示发现不同或冲突的字面量，`missing` 表示在已检查的根页中未取到对应字段。先看 `root_checked` 确认是否尝试抓取。使用 `profile_differences` 定位待核对字段，再在门户前端核实实际请求。单一合法的 `authloginport` 可建议为 `LOGIN_PORT`。旧表单路径与其他未核实字段留待人工确认。已有配置覆盖项应一并核对。

单点差异优先用 `config.env` 已支持的覆盖项。需要新增档案时，用脱敏样本分别记录根页字段、状态回调与真正的登录请求结构，据此填上表中的字段，再在配置加载器注册档案并加入离线测试。仓库目前只加载 `drcom-eportal`。

PR 请附已确认的适用范围、脱敏的 probe 字段与门户响应结构、覆盖的测试与实际结果。用文档保留地址替换本机和门户地址，去掉账号、密码、域名标识、MAC 原文、Cookie 值、ss5、uid、URL 查询和其他会话字段。分享脱敏摘要或证据片段前，请人工核对并去掉精确时间戳与轮次计数。 [贡献说明](../CONTRIBUTING.md)

登录请求的 MAC 使用 **12 位大写十六进制字符，无分隔符**。仅当用户通过官方渠道独立核实门户主机、端口和路径后才使用建议值。网卡可留空跟随默认路由。单信号门户保持 `uncertain`。

---
name: Probe 诊断报告
about: 报告门户识别、根页档案差异或网络判定问题
---

请使用 Linux 上的 `drcom-guard probe --json`。未安装时，从仓库运行 `PYTHONPATH=src python3 -B -m drcom_guard probe --json`。

- Python 版本与 drcom-guard 版本或修订号
- probe 退出码、结论、置信度与依据
- 两组探针结果、chkstatus 格式及 result
- 根页字段分类、档案差异与已核实的覆盖项
- 若此前运行过，附脱敏后的 status 与能说明问题的证据片段

提交前请替换真实地址和本地标识。不要贴密码、账号、凭据文件、Cookie 值、URL 查询、ss5、uid 或 MAC 原文。

贴出脱敏摘要或证据前，请人工核对并去掉精确时间戳和轮次计数。时间戳、退出码分布、失败阶段和 `body_bytes` 等结构元数据可能暴露运维窗口与网络抖动规律。

For English reports, include the version, result, confidence, chkstatus format, profile differences and reviewed probe excerpts. Never paste passwords or unredacted evidence.

Before posting a redacted summary or evidence, review it manually and remove exact timestamps and round counts. Structural metadata such as timestamps, exit code distributions, failure stages, and `body_bytes` can reveal maintenance windows and patterns of network instability.

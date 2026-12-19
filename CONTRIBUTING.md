# 贡献说明

[English](CONTRIBUTING.en.md) · 简体中文为权威版

范围为 Linux 上经校方允许的 Dr.COM eportal 网页认证。维护按能力尽力而为。新门户请附脱敏的根页、chkstatus 和登录请求结构样本、离线测试及实际验证范围。请勿上传密码、日志原件或未经人工核对的证据包。

贴出脱敏摘要或证据前，请打开拟分享的副本逐项人工核对，去掉精确时间戳和轮次计数。检查正文、文件名、清单和归档元数据。时间戳、退出码分布、失败阶段和 `body_bytes`（响应正文的字节数）等结构元数据可能暴露运维窗口与网络抖动规律。只分享定位问题所需的片段。 [安全说明](SECURITY.md)

从仓库根目录执行 `PYTHONPATH=src python3 -m unittest discover -s tests -t .`。用 `python3 -m compileall -q src tests`，并对所有 `.sh` 运行 `sh -n`。同步改动涉及的中英文文档。发布前请在有权限的仓库中单独检查历史记录。

项目技术反馈邮箱见 [README](README.md) 末尾。

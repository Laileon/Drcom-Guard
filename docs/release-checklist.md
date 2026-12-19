# 公开发布前检查清单

[English](release-checklist.en.md) · 简体中文为权威版

这份清单供有授权的维护者人工检查。删仓、建仓、推送、公开和打 tag 各由维护者决定。

1. 从已审查的工作树制作源码包。列出包内项目（例如 `tar -tf SOURCE.tar.gz`），确认没有任何层级的 `.git` 目录或文件，也没有配置、凭据、备份、证据、日志和本地构建产物，再把源码带入新仓库。
2. 在新干净仓库**首次提交前**，设置仓库级 `git config --local user.name` 和 `git config --local user.email`。邮箱用 GitHub 为该账号提供的 noreply 地址，或本人已确认可公开的邮箱。提交邮箱会写入作者或提交者元数据，公开后无法撤回他人已保存的副本。修改本地设置也不会更新既有提交。
3. 推送前核对所有将发布的作者和提交者身份，并对工作树做秘密扫描（支持 `dir` 子命令的 Gitleaks 版本）：

   ```sh
   git log --format='%an %ae %cn %ce' | sort -u
   gitleaks dir .
   ```

   同时人工扫描工作树，包含隐藏文件、fixtures 和 `tests/SELFTEST.md`。检查手机号、学号、校园网段、真实门户和个人域名，以及内部用语、旧路径和机器名。仅保留已确认公开的联系地址和脱敏测试值。扫描工具可能漏报内部用语。
4. 复核 `.github/workflows/ci.yml` 的顶层权限为 `permissions: contents: read`（YAML 写作 `permissions:` 下缩进的 `contents: read`）。删仓重建后，在新 GitHub 仓库重新开启 **Private vulnerability reporting**，核对安全页的私下报告入口。[安全说明](../SECURITY.md)
5. 打 tag 前，用将要发布的最终提交及其 systemd 单元跑一夜，记录提交号、日期、时长和结果。让 [实测矩阵](tested-matrix.md) 明确对应此次运行。

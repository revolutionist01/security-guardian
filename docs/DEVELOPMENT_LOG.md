# 开发记录与路线

## 2026-12-03　Foundation 工作区

项目以 v1.2 设计文档为基线，首发目标为 Windows 11。最初在 Mac 验证了只读扫描和签名测试包，随后建立正式 Rust 工作区。扫描库位于 `crates/scanner/`，命令行客户端位于 `crates/cli/`。SQLite 迁移与跨平台验收测试分别位于 `migrations/` 和 `tests/`。迁移对照使用 5 个目标、两种扫描模式，各组的 JSON 与退出码保持一致。

GitHub Actions 验证 macOS 与 Windows x64，并为成功的 Windows 主分支构建保存开发版程序及其 SHA-256。具体运行记录见 [测试报告](TEST_REPORT.md)。

## 下一阶段

1. 将作业状态与 findings 接入存储，覆盖事务中断、重启恢复与规则包验证。
2. 在 Windows 11 实机验证权限、NTFS 身份、junction 和 Defender 共存，记录系统版本与提交。
3. Foundation 验收通过后，再按 v1.2 接入 YARA-X、PE 静态启发式和证据融合。

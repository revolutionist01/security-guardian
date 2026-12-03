# 开发记录与路线

## 2026-12-03　Foundation 工作区

项目以 v1.2 设计文档为基线，首发目标为 Windows 11。最初在 Mac 验证了只读扫描和签名测试包，随后建立正式 Rust 工作区。扫描库位于 `crates/scanner/`，命令行客户端位于 `crates/cli/`。SQLite 迁移与跨平台验收测试分别位于 `migrations/` 和 `tests/`。迁移对照使用 5 个目标、两种扫描模式，各组的 JSON 与退出码保持一致。

GitHub Actions 验证 macOS 与 Windows x64，并为成功的 Windows 主分支构建保存开发版程序及其 SHA-256。具体运行记录见 [测试报告](TEST_REPORT.md)。

## 2026-12-03　前台执行器与 Windows 构建

代码已保存至 `main` 的 `4a9b39a`。新增 `sg-worker`，在普通用户权限下用 SQLite 保存扫描作业及结果；进程中断后可查询原作业并重新提交。签名规则包支持固定公钥、原子激活、拒绝降级和同版本冲突。演示包包含两条无害文本规则。修正了扫描范围与状态目录重叠的检查，以及 Windows 编译时的目录创建警告。

首版扫描器的 [双平台验证](https://github.com/revolutionist01/security-guardian/actions/runs/47080323937) 通过。最新提交的 [Windows Server 2022 x64 复验](https://github.com/revolutionist01/security-guardian/actions/runs/47096131575) 已完成构建，作业中断恢复、规则包激活和 NTFS 拒绝读取均通过。旧库迁移用例失败，当前 Windows 工作流整体未通过。Windows 11 实机尚待验收。

## 下一阶段

1. 排查 Windows 下 v1 数据库被识别为陌生模式的原因，比对实际建表定义与参考库，包括换行差异。保留对未知数据库的拒绝保护，重跑双平台测试。
2. 在 Windows 11 x64 的本地 NTFS 上按 [交接步骤](WINDOWS_HANDOFF.md) 验证权限、junction、长路径、Defender 共存和进程中断恢复，记录系统版本、提交号及结果。
3. 实机验收后推进 Windows 服务、Named Pipe 调用权限、YARA-X 和 PE 静态检测。

# Foundation 验证记录

| 环境 | 实际结果 |
| --- | --- |
| 本机 macOS ARM64 | `4a9b39a` 通过 `scripts/verify.sh`。10 项 Rust 与 15 项 Python 测试通过，1 项 Windows 权限用例跳过。Cargo.lock 审计覆盖 85 个包，未命中当次公告。 |
| Mac 上的 Windows 目标类型检查 | 首版扫描库和 CLI 已通过 x86_64-pc-windows-msvc 类型检查。 |
| 首版 macOS 与 Windows x64 | `c279005` 的 [双平台工作流](https://github.com/revolutionist01/security-guardian/actions/runs/47080323937) 通过。 |
| 最新托管 macOS | `4a9b39a` 的 macOS 作业通过。 |
| 最新托管 Windows Server 2022 x64 | `4a9b39a` 构建、Clippy 和 9 项 Rust 测试通过。16 项 Python 测试中，13 项通过、2 项 POSIX 专项跳过、1 项旧库迁移失败。 |
| Windows 11 实机与隔离虚拟机 | 尚待验证。 |

[最新复验记录](https://github.com/revolutionist01/security-guardian/actions/runs/47096131575) 中，前台进程被终止后的恢复、规则包激活、结果落库和 NTFS DACL 拒绝读取均已通过。失败点为 `test_v1_migration_and_foreign_db` 的已知 v1 库升级步骤，执行器返回 `unknown_database_schema` 和退出码 64。该次运行未上传 Windows 开发包。[前一次运行](https://github.com/revolutionist01/security-guardian/actions/runs/47095551551) 的 Windows Clippy 警告已在本次修正。

## 可复现检查

在 Mac 项目根目录运行 `scripts/verify.sh`。该脚本检查格式、Clippy、锁定构建、单元与黑盒测试、工作流语法和 RustSec 公告。本地对正式工作区锁文件执行的 cargo-audit 未命中已知公告。

- 正常、空、8 MiB 及超过上限的文件，对照独立的 SHA-256 实现检验摘要；无规则、权限拒绝、文件不存在和部分覆盖均具有显式结果。
- 检查目录、链接及其祖先、FIFO、过深目录、任务为空、参数错误、退出码和汇总计数。Windows 专项测试含 NTFS junction 和临时文件 DACL。
- 在真实文件上验证内容变化、同内容对象替换和父目录替换；提前 EOF、超时和伪零长度均丢弃摘要。
- 验证 Ed25519 签名以及清单、载荷、时间边界和无害规则命中。已知 fixture 的 SHA-256 为 `b04bb7dae9dcf91b32c84bf56a363577662833179d05ef9dff61feaeffe4231c`。
- SQLite 使用 WAL 和外键检查字段与引用约束，子进程中止模拟事务中断。Windows 11 实际掉电和恢复须单独验证。
- 原型与新入口用 10 组真实命令对照，解析后的 JSON 及退出码一致。

无害测试包用于验证检测与报告链路。真实检测率、误报率、吞吐量及隔离恢复率尚无测量结果。

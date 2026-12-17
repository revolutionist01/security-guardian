# 开发记录与路线

## 2026-12-17　YARA-X 内容检测

- `25c0ca0` 将 YARA-X 1.25.0 直接集成到 Rust 扫描器和执行器。演示规则要求两个无害文本标记同时存在。开发通道新增签名 schema 2 规则包，可同时提供精确哈希和 YARA-X 源码。原有 schema 1 开发包仍可使用。
- `d792d99` 更新 Windows 演示脚本、离线 HTML 和 CI，加入两份内容不同但命中同一模式的样本。展开结果可核对引擎版本、规则编号、文件摘要和规则源码摘要。数据库从 v1 或 v2 迁移到 v3，旧作业保留原始证据。
- 本次工作对应 v1.2 第 06 节的模式签名、第 09 节的发现记录、第 13 节的签名更新与第 14 节的结果展示。第 18 节路线中的 Phase 2 已开始内容检测部分，Windows 11 实机与受控断电测试仍待验收。[双平台 CI 50007230542](https://github.com/revolutionist01/security-guardian/actions/runs/50007230542) 通过，macOS 32 项、Windows Server 2022 x64 30 项通过。[验证记录](TEST_REPORT.md)

### 下一步

在 Windows 11 普通用户、本地 NTFS 和 Defender 启用的环境复验权限、长路径、链接及规则命中。断电恢复使用可回滚虚拟机。后续按 v1.2 推进受限进程、Windows 服务、Named Pipe 权限和 PE 静态分析。

## 2026-12-17　Windows 迁移修复与历史报告

- `abd16eb` 修复 Windows 旧库迁移。SQLite 保存建表语句中的换行，旧版精确比较会误拒绝 CRLF 与 LF 不一致的已知 v1 库。比较时只统一这两种换行，迁移脚本固定为 LF。两种库均保留历史记录，拒绝陌生库的测试同时通过。
- `b9504d1` 更新锁文件中的 serde_json 至 1.0.157、serde 系列至 1.0.230，处理本次依赖审计发现的三条公告及撤回版本。[首次复验](https://github.com/revolutionist01/security-guardian/actions/runs/49998437514)
- `1f6febf` 增加最近 20 次作业、按编号查询逐文件证据和离线 HTML 导出。报告按扫描时的规则和摘要还原结果，支持搜索、筛选、展开和打印。对应 v1.2 第 05、09、14、15 节。
- `ef3eb8b` 在 Windows Server 2022 x64 上运行打包后的无害演示。主分支 CI 产出含两个程序、演示脚本、签名测试包及校验清单的开发包。[双平台验证](https://github.com/revolutionist01/security-guardian/actions/runs/49998954394) · [测试报告](TEST_REPORT.md)

## 2026-12-03　Foundation 工作区

项目以 v1.2 设计文档为基线，首发目标为 Windows 11。最初在 Mac 验证了只读扫描和签名测试包，随后建立正式 Rust 工作区。扫描库位于 `crates/scanner/`，命令行客户端位于 `crates/cli/`。SQLite 迁移与跨平台验收测试分别位于 `migrations/` 和 `tests/`。迁移对照使用 5 个目标、两种扫描模式，各组的 JSON 与退出码保持一致。

GitHub Actions 验证 macOS 与 Windows x64，并为成功的 Windows 主分支构建保存开发版程序及其 SHA-256。具体运行记录见 [测试报告](TEST_REPORT.md)。

## 2026-12-03　前台执行器与 Windows 构建

代码已保存至 `main` 的 `4a9b39a`。新增 `sg-worker`，在普通用户权限下用 SQLite 保存扫描作业及结果；进程中断后可查询原作业并重新提交。签名规则包支持固定公钥、原子激活、拒绝降级和同版本冲突。演示包包含两条无害文本规则。修正了扫描范围与状态目录重叠的检查，以及 Windows 编译时的目录创建警告。

首版扫描器的 [双平台验证](https://github.com/revolutionist01/security-guardian/actions/runs/47080323937) 通过。当日 [Windows Server 2022 x64 复验](https://github.com/revolutionist01/security-guardian/actions/runs/47096131575) 已完成构建，作业中断恢复、规则包激活和 NTFS 拒绝读取均通过。旧库迁移用例失败，该次 Windows 工作流未通过。Windows 11 实机尚待验收。

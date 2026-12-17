# Security Guardian verification records

## 2026-12-17 Local Mac GUI

[Revision `64e5ee7`](https://github.com/revolutionist01/security-guardian/commit/64e5ee759981566dc3708d1f9d6984dccd7f19d6) was tested on this Apple silicon Mac. The app uses AppKit, WebKit and a bundled Rust worker. The CI workflow does not cover the macOS GUI. The [earlier Windows job](https://github.com/revolutionist01/security-guardian/actions/runs/50041794702/job/154265576786) exercised the command-line demo at `457ccd6`. Windows GUI and Windows 11 hardware acceptance remain open.

- A separate local test bundle exercised the Start scan button, a repeat scan, history retrieval, one injected file target and recovery after rejecting a target overlapping the state directory. The five harmless inputs produced one simulated Malicious result, three Suspicious results, one Clean result and zero incomplete checks. Native picker interaction was not automated.
- An offline Chromium test loaded the actual saved job into the embedded report through a test bridge. Three consecutive runs passed filtering to both YARA-X hits, expanding both rows, searching for the variant digest and filtering three Suspicious rows.
- The final app launched and created its private store. Ad hoc signature verification, formatting, Clippy, 12 Rust tests, 20 Python tests, workflow lint and dependency audit passed. One Windows-only Python test was skipped.

## 2026-12-17 YARA-X pattern detection

[Tested revision d792d99](https://github.com/revolutionist01/security-guardian/commit/d792d9927d3b7d928c0728e7a5fb083e5d71d7ed) passed [both jobs in run 50007230542](https://github.com/revolutionist01/security-guardian/actions/runs/50007230542). Each environment is counted separately. The portable demo check is additional.

| Environment | Rust passed | Python passed | Failed | Skipped |
| --- | ---: | ---: | ---: | ---: |
| [macOS ARM64](https://github.com/revolutionist01/security-guardian/actions/runs/50007230542/job/154147621824), local and hosted, each | 12 | 20 | 0 | 1 |
| [Windows Server 2022 x64](https://github.com/revolutionist01/security-guardian/actions/runs/50007230542/job/154147621391), hosted | 11 | 19 | 0 | 2 |
| Windows 11 hardware | Pending | Pending | — | — |

- **Pattern matching.** The integrated YARA-X 1.25.0 detector matched `SG_Demo_Training_Pattern` on the original and revised worksheets. Their SHA-256 digests begin with `a6dc471e` and `87ad52fa`. An independent local run with the YARA-X CLI reproduced both matches. Adding a line retained the match. Removing one marker cleared it.
- **Regression tests.** A rule spanning a 64 KiB read boundary matched. A one-marker control remained Clean. Tests cover invalid and oversized source, disabled includes, timeout reporting, signed schema 2 activation, failed replacement and exact-hash priority with multiple pattern matches. SQLite v1 and v2 upgrade tests preserve historical evidence and v3 retains the engine version, rule-source digest and matched IDs after restart.
- **Five-file demo.** Windows ran the packaged script in check mode and verified one Malicious, three Suspicious and one Clean result. Two files matched YARA-X and had distinct file hashes. The source digest matched the included demo.yar. All inputs are harmless. Offline browser checks on macOS covered the two-hit filter, search, details, empty results, narrow layout and print rendering.
- **Build integrity.** Local verification passed formatting, Clippy, builds, tests, workflow lint and RustSec audit of 229 locked packages. The scanner and CLI also passed the x86_64-pc-windows-msvc target check. The downloaded Windows ZIP matched the GitHub artifact digest `ef197d2b04d83cd163eb603c12c3e649b0a8336ac4ca5fce00d1764e7316b466`. Both executables were x86-64 PE files. All 11 file checksums passed.
- **Scope.** Windows 11 device testing, Defender coexistence and controlled power interruption remain open. Rules run in process with a cooperative timeout. Real-world detection and false-positive rates remain unmeasured.

## 2026-12-17 Earlier hash-only verification

Software revision [ef3eb8b](https://github.com/revolutionist01/security-guardian/commit/ef3eb8b9f39e3547bbde271166f79d5cef7c392e) passed [both CI jobs](https://github.com/revolutionist01/security-guardian/actions/runs/49998954394). Each row counts test cases in one environment. The Windows demo check is separate from the test counts.

| Environment | Rust passed | Python passed | Skipped | Failed |
| --- | ---: | ---: | ---: | ---: |
| macOS ARM64, local and hosted (each) | 10 | 18 | 1 Windows ACL case | 0 |
| Windows Server 2022 x64, hosted | 9 | 17 | 2 POSIX cases | 0 |
| Windows 11 x64 hardware | Pending | Pending | — | — |

- **Migration.** The previous worker returned exit 64 on a v1 database created with CRLF and succeeded on LF. Both variants now preserve completed jobs and findings, mark a running job interrupted and pass the foreign key check. The unrelated database remains byte-for-byte intact. [Migration run](https://github.com/revolutionist01/security-guardian/actions/runs/49998437514)
- **Report integrity.** Automated tests remove the scanned folder before exporting the saved findings. They check the original rule context, all verdicts, job ordering and safe handling of stored text containing HTML. Exporting an interrupted job fails explicitly. Offline Chrome checks on the Mac covered search by rule and digest, filters, detail expansion, empty results, narrow layout and print rendering.
- **Portable demo.** The Windows runner executed the packaged script and verified one simulated Malicious hit, one Suspicious hit and one Clean result. The downloaded archive matched the GitHub SHA-256 and all eight entries in its checksum manifest. Both executables are x86-64 PE files. [Windows job](https://github.com/revolutionist01/security-guardian/actions/runs/49998954394/job/154120307466)
- **Tooling.** Local formatting, Clippy, locked builds, workflow lint and RustSec audit passed. The audit checked 85 locked packages. The scanner library and CLI also passed the x86_64-pc-windows-msvc target check. [macOS job](https://github.com/revolutionist01/security-guardian/actions/runs/49998954394/job/154120307825)
- **Acceptance still open.** Windows 11 device testing, Defender coexistence and controlled power interruption in a disposable VM require separate evidence. The demo uses harmless text and provides no estimate of real-world detection or false-positive rates.

## 2026-12-03 历史基线

| 环境 | 实际结果 |
| --- | --- |
| 本机 macOS ARM64 | `4a9b39a` 通过 `scripts/verify.sh`。10 项 Rust 与 15 项 Python 测试通过，1 项 Windows 权限用例跳过。Cargo.lock 审计覆盖 85 个包，未命中当次公告。 |
| Mac 上的 Windows 目标类型检查 | 首版扫描库和 CLI 已通过 x86_64-pc-windows-msvc 类型检查。 |
| 首版 macOS 与 Windows x64 | `c279005` 的 [双平台工作流](https://github.com/revolutionist01/security-guardian/actions/runs/47080323937) 通过。 |
| 当日托管 macOS | `4a9b39a` 的 macOS 作业通过。 |
| 当日托管 Windows Server 2022 x64 | `4a9b39a` 构建、Clippy 和 9 项 Rust 测试通过。16 项 Python 测试中，13 项通过、2 项 POSIX 专项跳过、1 项旧库迁移失败。 |
| Windows 11 实机与隔离虚拟机 | 尚待验证。 |

[12 月 3 日复验记录](https://github.com/revolutionist01/security-guardian/actions/runs/47096131575) 中，前台进程被终止后的恢复、规则包激活、结果落库和 NTFS DACL 拒绝读取均已通过。失败点为 `test_v1_migration_and_foreign_db` 的已知 v1 库升级步骤，执行器返回 `unknown_database_schema` 和退出码 64。该次运行未上传 Windows 开发包。[前一次运行](https://github.com/revolutionist01/security-guardian/actions/runs/47095551551) 的 Windows Clippy 警告已在本次修正。

## 可复现检查

在 Mac 项目根目录运行 `scripts/verify.sh`。该脚本检查格式、Clippy、锁定构建、单元与黑盒测试、工作流语法和 RustSec 公告。本地对正式工作区锁文件执行的 cargo-audit 未命中已知公告。

- 正常、空、8 MiB 及超过上限的文件，对照独立的 SHA-256 实现检验摘要；无规则、权限拒绝、文件不存在和部分覆盖均具有显式结果。
- 检查目录、链接及其祖先、FIFO、过深目录、任务为空、参数错误、退出码和汇总计数。Windows 专项测试含 NTFS junction 和临时文件 DACL。
- 在真实文件上验证内容变化、同内容对象替换和父目录替换；提前 EOF、超时和伪零长度均丢弃摘要。
- 验证 Ed25519 签名以及清单、载荷、时间边界和无害规则命中。已知 fixture 的 SHA-256 为 `b04bb7dae9dcf91b32c84bf56a363577662833179d05ef9dff61feaeffe4231c`。
- SQLite 使用 WAL 和外键检查字段与引用约束，子进程中止模拟事务中断。Windows 11 实际掉电和恢复须单独验证。
- 原型与新入口用 10 组真实命令对照，解析后的 JSON 及退出码一致。

无害测试包用于验证检测与报告链路。真实检测率、误报率、吞吐量及隔离恢复率尚无测量结果。

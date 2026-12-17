# Security Guardian

Security Guardian is a Windows-first anti-malware research project. The Rust scanner checks local files using exact SHA-256 signatures and YARA-X 1.25.0 content rules. Its foreground worker saves jobs to SQLite and exports searchable offline HTML reports. The demonstration uses two signed hash signatures and one built-in YARA-X rule on harmless text. Windows 11 hardware acceptance is pending.

**[macOS desktop demo](desktop/macos/)**. On a Mac with Rust and the Xcode Command Line Tools, run these commands from the repository root. The first build downloads the locked dependencies. The app can then scan offline.

```sh
. scripts/project-env.sh
cargo build --locked -p sg-worker
desktop/macos/build.sh
open "reports/Security Guardian.app"
```

Select **Demo set** and click **Start scan**. Choose **YARA-X hits (2)** and expand both worksheets to compare their hashes. **Choose file** and **Choose folder** let you scan other local inputs with the same demonstration rules. **Scan history** reopens saved results and **Open full report** opens an offline copy in your browser. The app keeps its database and exports in `reports/.local/guardian/`. The [test record](docs/TEST_REPORT.md) distinguishes local GUI checks from Windows command-line tests.

**Windows x64 demo.** In the [CI runs](https://github.com/revolutionist01/security-guardian/actions/workflows/ci.yml), select a successful main build, download the Windows artifact while signed in, then extract the complete archive into a writable folder. Double-click `Run-Demo.cmd`. It runs a local scan and opens a report in your browser. Click **YARA-X hits (2)** and expand both rows. The original and revised worksheets have different SHA-256 hashes, yet both contain the two markers required by the [same rule](crates/scanner/fixtures/demo.yar).

| Demo file | Expected result | Evidence |
| --- | --- | --- |
| `known.txt` | Malicious | Simulated match on `SG-DEMO-KNOWN` |
| `review.txt` | Suspicious | Simulated match on `SG-DEMO-REVIEW` |
| `pattern.txt` and `variant.txt` | Suspicious | YARA-X rule `SG_Demo_Training_Pattern` |
| `notes.txt` | Clean | No enabled rule matched |

面向 Windows 11 的反恶意软件研究项目。Foundation 阶段提供只读命令行工具 `sg-scan`，可扫描单个文件或目录，输出 SHA-256、检测覆盖范围和 JSON 报告。演示模式同时检查两条签名哈希规则和一条编译进程序的 YARA-X 文本规则。

`crates/scanner/` 实现文件发现、身份复核、规则校验和扫描报告。`crates/cli/` 提供命令行入口，`crates/worker/` 保存作业并导出报告。`migrations/` 与 `tests/` 保存数据库迁移和跨平台验收用例。

## 运行第一个扫描

在 Mac 终端进入本目录，执行如下命令。第一次构建会下载锁文件中的依赖，之后扫描可离线运行。

```sh
. scripts/project-env.sh
cargo build --workspace --locked
"$CARGO_TARGET_DIR/debug/sg-scan" --demo-rules crates/scanner/fixtures/known.txt
```

这次扫描读取一份无害文本，预期退出码为 1，JSON 中有 `rule_pack=test-only/1`、`verdict=Malicious` 和规则 `SG-DEMO-KNOWN`。去掉 `--demo-rules` 后，同一文件仍产生 SHA-256，结果为 `Unsupported / no_detection_rules`，退出码为 2。可以把最后一个参数换成本地普通文件或目录。在终端查看或将输出重定向到本目录的 `.local/`。路径以扫描目标为基点，单文件目标用 `.` 表示。

| 退出码 | 含义 |
| --- | --- |
| 0 | 已启用测试包，所有结果均为 Clean；或成功显示帮助 |
| 1 | 有测试特征命中 |
| 2 | 有未覆盖、跳过或出错的项目 |
| 3 | 同时有命中和不完整项 |
| 64 | 参数、规则校验、时钟或报告输出失败，不能使用这次输出 |

`scripts/verify.sh` 会运行格式、Clippy、Rust 测试、CLI 黑盒测试、SQLite 事务测试、Actions 语法检查和依赖审计。依赖审计需要访问 RustSec。优先从下列记录继续工作。

| 记录 | 用途 |
| --- | --- |
| [Mac 环境](docs/ENVIRONMENT_SETUP_MAC.md) | 工具位置、版本、验证和 GitHub 授权 |
| [迁移与 Windows Codex 交接](docs/WINDOWS_HANDOFF.md) | 在备用机上定位原仓库、保存未提交内容、验证 Windows x64 |
| [架构与威胁边界](docs/ARCHITECTURE.md) | 设计基线、模块契约、检测范围和后续服务边界 |
| [路线与开发记录](docs/DEVELOPMENT_LOG.md) | 恢复优先级、验收缺口与本次交付 |
| [测试报告](docs/TEST_REPORT.md) | 实际运行的测试与各平台证据 |

设计基线 v1.2（2026-11-19）及原任务书保存在主工作站的 `docs/reference/`。该目录和 `.local/` 仅在本地使用。

## YARA-X content matching

From the Mac project root, load the project environment and build as above. Then compare the two harmless worksheets.

```sh
"$CARGO_TARGET_DIR/debug/sg-scan" --demo-rules crates/scanner/fixtures/pattern.txt
"$CARGO_TARGET_DIR/debug/sg-scan" --demo-rules crates/scanner/fixtures/variant.txt
```

Each returns exit code 1 with `reason=yara_pattern_match`. Inspect `items[0].yara` for the engine version, rule-source digest, matching rule IDs and any error. A standalone pattern match requests review (Suspicious). An exact hash match keeps its verdict and primary ID even when YARA-X also matches. An incomplete detector sets the incomplete exit bit. Running without rules still returns a fingerprint with Unsupported.

The YARA-X library is linked into both programs. The demo pattern is embedded at build time. The copy of `demo.yar` in the ZIP is for inspection. To supply updated rules, the development channel accepts a signed schema 2 pack as described in the [architecture notes](docs/ARCHITECTURE.md). Existing schema 1 development packs remain hash-only.

## Windows 验证

`main` 的代码变更和相关 PR 在 macOS ARM64 与 Windows Server 2022 x64 上构建并测试。主分支或手动运行的 Windows 作业成功后，可从对应运行下载开发包，保留 7 天。解压到本地可写目录，双击 `Run-Demo.cmd` 即可扫描五个无害文本文件并在浏览器中查看报告。Windows 11 实机验收单独记录。[GitHub Actions](https://github.com/revolutionist01/security-guardian/actions/workflows/ci.yml)

## 保存和恢复扫描作业

`sg-worker` 是普通用户权限下的前台程序。每个状态目录保存一个 SQLite 数据库，只允许一个工作进程同时写入。从项目根目录可直接运行以下无害示例。

```sh
. scripts/project-env.sh
cargo build --workspace --locked
worker="$CARGO_TARGET_DIR/debug/sg-worker"
"$worker" .local/demo-state init-demo
"$worker" .local/demo-state activate crates/scanner/fixtures
"$worker" .local/demo-state scan crates/scanner/fixtures/known.txt
"$worker" .local/demo-state status 1
```

最后一条命令中的 1 适用于全新状态目录，重复运行时应使用报告返回的 job_id。扫描输出包含作业号和 JSON 报告。测试特征命中返回 1；全新状态目录中没有规则时，只记录文件指纹并返回 2。进程在提交结果前退出，下一次打开状态目录时，遗留的 running 作业会标记为 interrupted。

使用开发者自己的规则时，可在新的专用状态目录运行 `init-key PUBLIC_KEY_HEX` 固定 Ed25519 公钥，再 `activate PACK_DIR`。开发通道名为 development，示例通道为 test-only。状态目录应由当前用户独占，并与扫描目标分开。该前台程序尚未注册为 Windows 服务。

## Review a saved scan

`history` lists the 20 most recent jobs, newest first. Use the job ID from the output. The example below continues the Mac example above with a fresh state directory and job 1.

```sh
"$worker" .local/demo-state history
"$worker" .local/demo-state report 1
"$worker" .local/demo-state report 1 --html > .local/report.html && open .local/report.html
```

Reports use the evidence saved at scan time. You can inspect a completed job after its source files change or a new rule pack becomes active. A job marked `interrupted` remains visible in history and requires a new scan. The HTML file contains relative paths, hashes and rule IDs. Share only reports from the intended demonstration files.

[Verification results](docs/TEST_REPORT.md) · [Windows instructions](docs/WINDOWS_HANDOFF.md) · [Development log](docs/DEVELOPMENT_LOG.md)

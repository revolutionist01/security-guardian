# Windows Codex 开发与验证交接

Windows 的首要任务是从公开仓库检出正式项目，在 Windows 11 x64 上运行与 CI 相同的测试，记录机器、提交和结果。新建的项目文件均保存在本机指定的 antimw 目录。

## 先运行 Windows x64 演示

在 [验证成功的工作流](https://github.com/revolutionist01/security-guardian/actions/runs/50007230542) 下载开发包，或使用已经校验的本地副本。解压完整 ZIP 到 Windows 的 `antimw` 项目内独立可写目录。以普通用户双击 `Run-Demo.cmd`，它会用随包提供的无害文本和新建的普通文本运行扫描，在 `.local` 下保存独立作业库、JSON 和 HTML。每次运行都会创建新目录。

预期浏览器显示五个无害文本文件，汇总为 Malicious 1、Suspicious 3、Clean 1。点击 YARA-X hits (2)，展开 pattern.txt 与 variant.txt，确认文件摘要不同，且均命中 SG_Demo_Training_Pattern。再次点击按钮查看全部文件，核实两条精确匹配和 notes.txt 的未命中结果。归档内已包含检测引擎。此步骤适合课堂演示，实机验收还需完成下列检查。

## 一　取得项目

首次使用时，从目标父目录执行 `gh repo clone revolutionist01/security-guardian antimw`，再进入 `antimw`。已有工作树时，先确认仓库根目录、origin、当前分支和未提交修改，再 fetch 并按分支关系快进同步。若目录内有其他文件，保留它们并检查来源。

## 二　Windows 环境及验证

按现有安装情况补齐 Git、GitHub CLI、Rustup stable x64 MSVC（CI 固定 1.100.1）、Visual Studio Build Tools 的 Desktop development with C++ 与 Windows SDK。保持 Defender 启用。Python 3 用于黑盒与 SQLite 测试。前端出现后再配置 Node LTS、pnpm 和 WebView2；此阶段无需 WDK。

以下命令在本地 antimw 根目录执行。使用普通用户、无害测试数据和本地 NTFS 目录。先确保测试失败可见，再记录摘要。

```powershell
$root = (Get-Location).Path
$env:CARGO_HOME = Join-Path $root '.local\cargo'
$env:CARGO_TARGET_DIR = Join-Path $root '.local\target'
$env:TEMP = Join-Path $root '.local\tmp'
$env:TMP = $env:TEMP
$env:PYTHONDONTWRITEBYTECODE = '1'
New-Item -ItemType Directory -Force $env:TEMP | Out-Null
rustc -vV
rustup show active-toolchain
cargo fmt --all --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --workspace
cargo build --locked --workspace
python -m unittest discover -s tests -v
& "$env:CARGO_TARGET_DIR\debug\sg-scan.exe" --demo-rules crates/scanner/fixtures/known.txt
$LASTEXITCODE
```

确认 `rustc -vV` 的 host 为 `x86_64-pc-windows-msvc`。最后一条扫描预期返回 1 并报告模拟命中。在临时测试树覆盖 NTFS junction、无权读取的文件、相同内容的文件替换、长路径以及 Defender 共存。对不可用的文件系统或权限记录实际错误。服务、ETW、ACL IPC 与隔离恢复尚待实现；真实样本测试需另行授权、使用独立可回滚虚拟机并按设计隔离。回传 Windows build、Rust 版本、分支和 SHA、命令、通过/失败/跳过数，以及脱敏后的首个失败原因。将 CI、实机和虚拟机结果分栏记录。

### Windows 11 实机验收记录

1. 记录 Windows build、文件系统、普通用户权限、Defender 状态及 `git rev-parse HEAD`。先运行上述测试，保存通过、失败、跳过数。
2. 在新的、仅当前用户可写的状态目录验证前台 worker。执行以下命令，用实际返回的 job_id 查询。确认文件哈希、规则标识和作业状态一致。

   ```powershell
   $worker = Join-Path $env:CARGO_TARGET_DIR 'debug/sg-worker.exe'
   & $worker .local/demo-state init-demo
   & $worker .local/demo-state activate crates/scanner/fixtures
   & $worker .local/demo-state scan crates/scanner/fixtures/known.txt
   & $worker .local/demo-state status 1
   ```

3. 在本地 NTFS 临时树覆盖 junction、拒绝读取、父目录或文件替换、普通长路径，以及开发版与 Defender 同时启用。长路径策略、扩展路径前缀和文件身份差异应记录实际结果。使用无害样本。
4. 在测试专用状态目录中断前台 worker，重启后确认旧作业为 interrupted、无部分结果，并可发起新作业。实际断电试验留给可回滚的隔离虚拟机。不要对日常主机强制断电。
5. 回传系统 build、提交 SHA、命令、退出码及脱敏证据。服务注册、服务账号、Named Pipe 调用者鉴权和系统 DACL 验收属于后续 Windows 开发。

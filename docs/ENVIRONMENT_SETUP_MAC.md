# Mac 开发环境

Foundation 在 Apple Silicon 上开发。验证过的工具版本为 Rust/Cargo 1.100.1、Apple CLT 27.2、Python 3.9、actionlint 1.7.12、cargo-audit 0.23.0。主程序的构建只需要 Rust 与系统开发工具；Python、actionlint 和 cargo-audit 用于验收。SQLite 的 schema 测试使用 Python 标准库。复核首次提交的公开文件使用 Gitleaks 8.30.1。

在项目根目录执行以下命令。首次依赖下载和 RustSec 公告库更新需要网络。

```sh
. scripts/project-env.sh
cargo build --workspace --locked
scripts/verify.sh
rustup target add x86_64-pc-windows-msvc
cargo check -p sg-scanner -p sg-scan --tests --locked --target x86_64-pc-windows-msvc
```

Cargo 缓存和构建产物在 `.local/cargo` 与 `.local/target`。测试临时数据在 `.local/test-work`。所有路径相对于当前项目。公共仓库不包含开发机缓存、设计文档原件、签名私钥或个人扫描记录。Windows 构建和实机验证见 [Windows 交接说明](WINDOWS_HANDOFF.md)。

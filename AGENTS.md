# Security Guardian 项目约定

- 项目工作保存在本机的 antimw 目录。进入根目录后先读 README、开发记录与测试报告。Mac 上先执行 `. scripts/project-env.sh`，将 Cargo 依赖、目标和临时文件保存在项目内。构建脚本和测试也必须遵守这一约定。日常开发工具可部署到标准的用户或系统位置。
- 以 `docs/reference/` 下的 v1.2 为设计基线。首发平台为 Windows 11。正式仓库为 `revolutionist01/security-guardian`。用户已确认此前只有开发文档。后续若发现早期代码，先清点其历史和本地修改，再评审合并。
- 开工前检查 `git rev-parse --show-toplevel`。如有正式仓库，核实 `git status --short --branch`、分支历史、远端归属和权限，保留工作树、暂存区及 stash。同步时 fetch 后检查分叉，只在关系明确时快进。按任务使用短分支，如 `feat/file-discovery`。
- 扫描与处置分离。无规则、权限拒绝、链接、变化文件、资源耗尽均须可见。将 Windows 专属代码限定在平台层。测试包只收录无害内容；主机和 CI 保留系统防护。特权、隔离、删除及终止进程的改动需要独立安全审查。
- 验证当前工作区用 `scripts/verify.sh`。对 Windows 条件分支再跑 x64 目标检查及原生测试，按平台记录证据。面向生产的文件解析和响应功能按 v1.2 增加安全和故障测试。
- 每次变更检查 diff、锁文件、签名测试与上传范围。提交采用 Conventional Commits，如 `test(scanner): cover file replacement`。仓库所有者、公开可见性与首次上传清单已经确认。改变发布范围或仓库设置时须核实用户授权。源代码同步仅使用已授权的远端。发布、强推、删除远端分支和覆盖历史需要单独决定。
- 首次上传采用明确的文件白名单。排除私钥、令牌、环境文件、签名材料、真实样本、隔离区、原始日志、备份、个人材料和本地原件。审查历史及 LFS 内容，不能只看最新工作树。
- GitHub 的仓库检查、CI 诊断、PR 反馈和发布使用官方插件对应技能。用本文件补充双平台验收与恢复约束。提交后记录 commit、CI run 与 Windows 实机证据到 `docs/DEVELOPMENT_LOG.md`、`docs/TEST_REPORT.md`。

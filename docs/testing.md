# 开发与验证

## 本机

核心命令需要 Go 1.24.2+ 和 OpenSSH。完整验证面向 macOS，包括 Go race、Swift、WebKit、Xcode、Python 3、Git 和 Node 相关检查。安装 Xcode 及命令行工具后，先检查 `go version`、`xcodebuild -version`、`python3 --version` 和 `node --version`。部分用例只在匹配平台或存在外部测试环境时运行。

TypeScript 语法检查可选，完整的 Mac 集成测试会用到。使用可信 Node 安装器提供的 root 所有、不可由普通用户改写的 `/usr/local/bin/node` 普通文件。安装专用解析器，避免运行项目内的解析器和插件。

```sh
npm install --ignore-scripts --no-audit --no-fund --prefix "$HOME/.local/share/cloudcode/typescript" typescript@5.9.3
go mod download
./scripts/verify
```

脚本在临时目录完成格式检查、静态检查、race、离线演示、Linux ARM64 交叉编译和托管参考构建测试。它不执行部署、登录或模型调用。单独在 Linux 运行 `go test -run TestDetachedGuestChild ./cmd/cloudcode` 可检查脱离进程组和继承输出管道的后代。

## 实机

在专用测试账号下依次运行 `cloudcode doctor`、`cloudcode smoke`、`cloudcode probe`。使用一次性项目检查以下场景。

| 故障或操作 | 验收条件 |
| --- | --- |
| 同一文件在本机同时被修改 | 拒绝过期写入，保留本机修改 |
| 隐藏路径、符号链接、模拟凭据 | 不向工具返回受保护正文 |
| 读写后以只读权限恢复 | 可以继续阅读，不能再次写入 |
| 未完成最终确认便断线 | 不宣称完整保存，可以找回最近一次确认记录 |
| 换到另一个已核验的目标 | 不自动沿用原目标的历史和授权 |
| 本机测试期间改动输入 | 不把旧版本结果报告为当前代码通过 |
| 批量还原超出备份容量 | 写入前拒绝。容量充足时先保存恢复前内容 |
| 取消终端、遗留子进程持有管道 | 等待有上限，回收子进程后再释放会话 |

通过预检后再由账号所有者执行一次真实登录、小范围代码修改、断线恢复和撤销。独立验收费用设置、网络策略与浏览器会话。将真实日志保存在仓库之外。

## 提交前

检查 `git diff --cached`、作者和提交邮箱。用 `python3 -IBS scripts/check-public.py` 扫描暂存内容，再用 Gitleaks 对目录和 Git 历史执行 `gitleaks dir . --redact=100` 和 `gitleaks git . --redact=100`。扫描工具有漏报和误报，仍需人工审阅。

# CloudCode

Run Claude Code on a trusted Linux host while keeping your working tree and Git checkout on a Mac. CloudCode connects the two over SSH and exposes selected local operations through MCP.

在 Mac 的终端或 Orca 中执行命令，Claude Code 在 Linux 上运行。Mac 保存项目、Git 工作区、授权记录和可恢复的会话。你选中的文件内容、工具结果和对话会经过远端，也可能发送给模型服务。

## 先试一次

在 macOS 上准备 Go 1.24.2 或更高版本。以下演示使用临时目录，不需要 SSH、Claude 账号或订阅。首次构建需要下载 go.mod 中的两个依赖。

```sh
git clone https://github.com/MaxHaiCom/cloudcode.git
cd cloudcode
mkdir -p bin
go build -trimpath -buildvcs=false -o bin/cloudcode ./cmd/cloudcode
./bin/cloudcode demo
./bin/cloudcode --help
```

演示会通过真实的 Unix 套接字和 MCP 读写临时文件，拒绝过期写入、越界路径和模拟凭据，模拟未确认断线，最后以只读权限重新打开已确认的历史。

## 选择运行方式

| 入口 | 适合场景 | 网络边界 |
| --- | --- | --- |
| [通用版](docs/setup.md) | 自己管理的 Linux 主机和独立用户，先用 SSH 跑通工作流 | 使用主机现有网络。需要固定出口时，先由管理员配置并验证网络策略 |
| [托管部署源码](managed/README.md) | 自建隔离环境、出口网关、浏览器窗口、设备预览、签名更新及回滚 | 包含策略和运维源码。公开模板没有可用的站点地址、凭据和部署摘要，离线参考构建拒绝连接真实站点 |

通用版不会自动安装代理、修改防火墙或接管现有 Claude 安装。请勿用通用二进制覆盖已配置网络策略的托管入口。两种方式都需要本人通过官方 CLI 登录。网页登录不能替代 CLI 授权。

## 从只读审阅开始

按[安装指南](docs/setup.md)完成 SSH、远端程序和本机 PATH 配置。在项目根目录运行以下命令。

```sh
cloudcode doctor
cloudcode smoke
cloudcode probe
cloudcode login
cloudcode account
cloudcode plan --dev --read-only
cloudcode dev --read-only
```

需要修改时先核对范围。下例只给一个文件写权限。可将路径换成自己的相对路径。

```sh
cloudcode plan --file README.md --edit src/main.go
cloudcode --file README.md --edit src/main.go
cloudcode changes
cloudcode sessions --verify
cloudcode resume
```

- `dev` 允许编辑和新建项目源码。用 `--scope` 缩小目录，`--file-ops` 另行开放移动和回收。使用 `--project-context` 前先看清单与规则内容。
- `resume` 按历史授权和当前清单取交集。如需开启本机测试、外部 MCP、图片或构建任务，要为本次会话明确指定。经由 `--mcp` 启动的程序有自己的权限。
- `checkpoint --file 路径` 可以在批量修改前留一个本机检查点。`restore 编号` 先预演，`restore 编号 --apply` 执行。覆盖前会保存独立恢复集，恢复不会删除新文件。
- 断开连接后先看 `changes` 和 `sessions --verify`。最后一次确认之后的输出可能丢失。`reconnect` 不会自动重放请求。Mac 休眠时，远端无法继续读取本机项目。

## 贡献与验证

[开发与验证](docs/testing.md)涵盖 macOS 测试依赖、Linux ARM64 构建和真实联测。提交前阅读[隐私与安全边界](SECURITY.md)。请使用临时数据复现问题，勿上传真实项目、终端会话、登录资料或部署清单。

源码采用 [Apache-2.0](LICENSE)。[第三方组件](THIRD_PARTY.md)保留各自许可。本项目独立维护，使用 Claude Code 还需遵循其官方使用条件。

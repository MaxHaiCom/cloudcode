# 通用版安装

目标是 macOS 客户端和一台你控制的 Linux 主机。通用版只提供 SSH 与应用层授权。远端管理员能看到授权内容，远端程序按主机当前网络设置出网。需要统一出口或断网保护的环境，先在主机侧做好独立隔离和断网演练，再使用真实账号。

## 1. 构建两端

在仓库根目录构建。将 Linux 的架构设为目标机器的 `arm64` 或 `amd64`。

```sh
mkdir -p bin
go build -trimpath -buildvcs=false -o bin/cloudcode ./cmd/cloudcode
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -buildvcs=false -o bin/cloudcode-linux ./cmd/cloudcode
export PATH="$PWD/bin:$PATH"
cloudcode demo
```

若已有同名工具，请先执行 `type -a cloudcode` 核对来源。也可以始终用完整路径启动。

## 2. 配置 Linux 专用账号

使用现有管理连接操作。为专用用户 `cloudcode` 准备可运行命令的 shell、私有主目录和独立 SSH 公钥。不给 sudo 权限，不与其他服务或账号混用。第一次安装可以在 Debian 或 Ubuntu 上执行下列命令，已存在的账号需先人工核对。将上一步的 Linux 文件经管理通道传到当前目录。

```sh
sudo useradd --create-home --shell /bin/bash cloudcode
sudo install -o root -g root -m 0755 cloudcode-linux /usr/local/bin/cloudcode
sudo install -d -o cloudcode -g cloudcode -m 0700 /dev/shm/cloudcode
findmnt -T /dev/shm/cloudcode
```

该目录必须位于 tmpfs。重启后要重新创建。使用 systemd 的主机可将下行放入独立的 `/etc/tmpfiles.d/cloudcode.conf`。

```text
d /dev/shm/cloudcode 0700 cloudcode cloudcode -
```

由管理员按 [Claude Code 官方安装说明](https://code.claude.com/docs/en/setup)准备 Linux 原生 CLI，在 `/usr/local/bin/claude` 提供可执行文件。检查两个程序都可由专用用户执行，且该用户不能修改这些程序或父目录。通用版在会话期间关闭自更新，管理员应定期核验上游版本、官方签名和升级后的 `probe` 结果。不要把个人环境变量、API 密钥、Cookie 或本机 Claude 配置同步到该用户。

## 3. 验证 SSH

本机用独立密钥 `~/.ssh/cloudcode`，只把公钥安装到远端。私钥须为当前用户拥有的单链接普通文件，权限 0600。客户端使用系统 OpenSSH、默认 22 端口、批处理模式，关闭配置继承、连接复用、SSH agent 和 X11 转发。需要该密钥能在上述条件下完成认证。请单独核对主机指纹，再将经确认的公钥写入本机标准 known_hosts。不要为通过预检关闭主机校验。

SSH 服务需允许 PTY 和远程 Unix socket 转发，使用 `StreamLocalBindMask 0177`。应限制不必要的 TCP 转发和端口监听。先验证有效配置并保留独立管理通道。请勿直接把托管版的 ForceCommand 配置套到通用版。

在 Mac 终端中把示例域名换成已核对的全限定域名或 IPv4。不要让仓库自带脚本替你选择目标。

```sh
export CLOUDCODE_HOST=dev.example.invalid
cloudcode doctor
cloudcode smoke
cloudcode probe
```

`doctor` 只检查本机参数和文件模式。`smoke` 在三次真实 SSH 连接中检查样例读写、断线、只读恢复。`probe` 运行官方 CLI 版本、空白认证和 MCP 连接检查，使用临时资料目录。三步都不需模型对话。

## 4. 使用与排障

在开发目录执行 `cloudcode login`，按照官方提示本人完成 Claude.ai 登录。再用 `cloudcode account` 和 `cloudcode ready` 核对。身份识别只依据官方 CLI 的状态字段，不核对余额、账单、订阅权益或额外用量开关。CLI 不兼容或订阅状态无法确认时会停止启动。

- 更换域名或 IP 会切换历史空间。不要将相同名称重新分配给无关机器。主机密钥发生变化时应独立核实，禁止盲目删除旧记录。
- 云端登录资料位于私有 tmpfs。重启、驱逐或清理后可能需要重新登录。tmpfs 可能使用交换分区，请按数据要求配置加密或禁用交换。
- 如看到配置忙或上次异常中断，先确认无其他会话和遗留进程，再使用原目标重开。不要直接复制或删除 profile。检查点和历史备份都留在 Mac。
- 已连接的本机项目受文件数量、类型、大小、路径及内容检查限制。先用 `plan` 核对文件清单。需要额外工具时从 `--help` 选择最小范围。

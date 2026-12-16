# gossh

[English](README.md) · 简体中文

gossh 是一个用 Go 编写的轻量级 SSH 服务器，支持 Windows、Linux 和 macOS。Windows 版使用 ConPTY，需要 Windows 10 1809 或更高版本。

- 支持密码和公钥认证，可同时启用。公钥认证支持 `authorized_keys` 中的 `from="..."` 选项。
- 支持带可调整大小的 PTY 的交互式 shell、通过 `ssh host cmd` 执行命令并返回退出码，以及传递部分环境变量。
- 登录用户是虚拟用户。`-user` 和 `-password` 用于登录认证，shell 以启动 `gossh` 的系统账户运行。
- 支持本地和动态转发（`ssh -L`、`ssh -D`）以及远程转发（`ssh -R`）。可通过 `-tcp-forwarding` 限制转发，也可用 `authorized_keys` 中的 `no-port-forwarding` 或 `restrict` 为单个密钥禁用转发。
- 不支持 SSH 代理转发、X11 转发、Unix 套接字转发和 SFTP 等子系统。

## 下载或构建

[GitHub Releases](https://github.com/BennyThink/vscode-sshd/releases) 提供 Windows、Linux 和 macOS 的 amd64、arm64 可执行文件。

在 Windows 上从源码构建：

```powershell
go build -o gossh.exe .
```

在 Linux 或 macOS 上构建：

```sh
go build -o gossh .
```

## 使用方法

```powershell
# 同时启用密码和公钥认证，默认仅允许本机连接
.\gossh.exe -port 2222 -user alice -password "s3cret" -authorized-keys C:\keys\authorized_keys

# 监听所有 IPv4 接口，仅允许本机和指定子网连接
.\gossh.exe -listen 0.0.0.0 -allow-ip "127.0.0.1,192.168.1.0/24" -user alice -password-file pw.txt

ssh -p 2222 alice@127.0.0.1

# TCP 端口转发
ssh -p 2222 -N -L 8080:127.0.0.1:80 alice@host    # 本地 8080 → 服务端 127.0.0.1:80
ssh -p 2222 -N -D 1080 alice@host                 # 通过服务端提供本地 SOCKS 代理
ssh -p 2222 -N -R 9000:127.0.0.1:3000 alice@host  # 服务端 127.0.0.1:9000 → 本地 3000
```

| 参数 | 默认值 | 说明 |
| --- | --- | --- |
| `-port` | `2222` | 监听端口。 |
| `-listen` | `127.0.0.1` | 监听地址。 |
| `-allow-ip` | `127.0.0.1,::1` | 允许连接的客户端 IP 或 CIDR 网段，以逗号分隔。开放远程连接时，需同时调整监听地址和此列表。 |
| `-user` | 必填 | 登录用户名。 |
| `-password` / `-password-file` / 环境变量 `GOSSH_PASSWORD` | | 登录密码。建议通过文件或环境变量传入，避免密码出现在进程列表中。 |
| `-authorized-keys` | | 公钥文件路径。每次尝试登录时都会重新读取，修改后无需重启。 |
| `-disable-password` | `false` | 禁用密码认证，仅允许公钥认证。 |
| `-host-key` | `gossh_host_ed25519_key` | 主机私钥路径。文件不存在时会自动生成，保留该文件可避免客户端遇到主机密钥变更。 |
| `-shell` | Windows 为 `powershell.exe`，其他平台为 `$SHELL` | 会话使用的 shell，支持 `cmd.exe`、`pwsh.exe` 和 Bash 类 shell。 |
| `-max-auth-tries` | `3` | 每个连接允许的最大认证尝试次数。 |
| `-tcp-forwarding` | `yes` | 转发模式。可选 `yes`、`no`、`local`（仅 `-L` 和 `-D`）或 `remote`（仅 `-R`）。 |
| `-gateway-ports` | `false` | 关闭时，`-R` 始终绑定到 `127.0.0.1`。开启后使用客户端指定的绑定地址，`-R 0.0.0.0:9000:...` 会将端口开放到网络。 |

## 测试

```sh
go test ./...
```

## 在 Windows 上使用 VS Code Remote - SSH

在 Windows 上安装微软的 OpenSSH Server 需要管理员权限。如果你只有普通用户权限，可以运行 gossh，作为 VS Code Remote - SSH 使用的自定义 SSH 服务器。将 gossh 的可执行文件重命名为 `sshd.exe`，然后以当前用户身份启动。下面的示例使用公钥认证，并监听 34222 端口：

```powershell
.\sshd.exe -user alice -disable-password -authorized-keys id_ed25519.pub -port 34222
```

## 许可证

[Apache License 2.0](LICENSE)

# gossh

English · [简体中文](README.zh-CN.md)

gossh is a minimal SSH server written in Go for Windows, Linux, and macOS. On Windows it uses ConPTY and requires Windows 10 version 1809 or later.

- Authentication: password and/or `authorized_keys`. The `from="..."` option in authorized_keys is honoured.
- Sessions: an interactive shell with a PTY (resizable), `ssh host cmd` with the command's exit code passed back, and selected `env` variables.
- Users are virtual. `-user` and `-password` are only login credentials; the shell runs as the account that started `gossh`.
- TCP port forwarding: local (`ssh -L`, `ssh -D`) and remote (`ssh -R`). It can be limited with `-tcp-forwarding`, and turned off for a single key with the `no-port-forwarding` (or `restrict`) option in authorized_keys.
- Agent forwarding, X11 forwarding, Unix-socket forwarding and subsystems such as sftp are rejected.

## Download or build

[GitHub Releases](https://github.com/BennyThink/vscode-sshd/releases) provides executables for Windows, Linux, and macOS on amd64 and arm64.

To build from source on Windows:

```powershell
go build -o gossh.exe .
```

On Linux or macOS:

```sh
go build -o gossh .
```

## Usage

```powershell
# Password and key authentication; only local connections allowed (the default)
.\gossh.exe -port 2222 -user alice -password "s3cret" -authorized-keys C:\keys\authorized_keys

# Open to the LAN, but only allow clients from one subnet
.\gossh.exe -listen 0.0.0.0 -allow-ip "127.0.0.1,192.168.1.0/24" -user alice -password-file pw.txt

ssh -p 2222 alice@127.0.0.1

# Port forwarding
ssh -p 2222 -N -L 8080:127.0.0.1:80 alice@host   # local:8080 -> host's 127.0.0.1:80
ssh -p 2222 -N -D 1080 alice@host                # SOCKS proxy through host
ssh -p 2222 -N -R 9000:127.0.0.1:3000 alice@host # host's 127.0.0.1:9000 -> local:3000
```

| Flag                                                  | Default                               | Description                                                                                                                                               |
| ----------------------------------------------------- | ------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `-port`                                               | `2222`                                | Listen port                                                                                                                                               |
| `-listen`                                             | `127.0.0.1`                           | Listen address                                                                                                                                            |
| `-allow-ip`                                           | `127.0.0.1,::1`                       | Comma-separated client IPs/CIDRs allowed to connect. If you change `-listen`, also widen this list, otherwise remote clients are still rejected           |
| `-user`                                               | (required)                            | Login user name                                                                                                                                           |
| `-password` / `-password-file` / env `GOSSH_PASSWORD` |                                       | Login password. Prefer the file or the env var so the password does not show up in process listings                                                       |
| `-authorized-keys`                                    |                                       | authorized_keys file. It is re-read on every login attempt, so edits apply without a restart                                                              |
| `-disable-password`                                   | `false`                               | Allow key authentication only                                                                                                                             |
| `-host-key`                                           | `gossh_host_ed25519_key`              | Host private key. Generated if missing; keep it so clients do not see a host-key change                                                                   |
| `-shell`                                              | `powershell.exe` (Windows) / `$SHELL` | Shell for sessions. `cmd.exe`, `pwsh.exe` and bash-style shells are supported                                                                             |
| `-max-auth-tries`                                     | `3`                                   | Maximum authentication attempts per connection                                                                                                            |
| `-tcp-forwarding`                                     | `yes`                                 | Allowed TCP forwarding: `yes`, `no`, `local` (`-L`/`-D` only) or `remote` (`-R` only)                                                                     |
| `-gateway-ports`                                      | `false`                               | When off, `-R` listeners always bind to `127.0.0.1`. When on, the client's bind address is used, so `-R 0.0.0.0:9000:...` exposes the port to the network |

## Test

```powershell
go test ./...
```

## VS Code Remote - SSH on Windows

Installing Microsoft's OpenSSH Server on Windows requires administrator privileges. If you only have a standard user account, you can run gossh as your SSH server for VS Code Remote - SSH. Rename the gossh executable to `sshd.exe`, then start it as your user. This example enables public-key authentication on port 34222:

```powershell
.\sshd.exe -user alice -disable-password -authorized-keys id_ed25519.pub -port 34222
```

## License

[Apache License 2.0](LICENSE)

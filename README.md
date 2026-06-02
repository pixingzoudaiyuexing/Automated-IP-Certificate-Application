# Automated IP Certificate Application

自动申请和续期 ZeroSSL IP 证书的小工具。它使用 ZeroSSL REST API 创建证书，自动生成带 IP SAN 的 CSR，通过 HTTP 文件验证完成签发，然后把 `cert.pem`、`chain.pem`、`fullchain.pem`、`privkey.pem` 安装到本机目录。

## 功能

- 支持公网 IP 证书申请。
- 支持 ZeroSSL 要求的 HTTP 文件验证。
- 支持两种验证模式：
  - `standalone`：验证时临时监听 80 端口，适合服务器没有 Web 服务的场景。
  - `webroot`：写入现有网站目录的 `/.well-known/pki-validation/`。
- 每次续期生成新的私钥和 CSR。
- 到期前自动续期，默认剩余 30 天以内重新申请。
- 支持 systemd timer 每天自动检查。
- 支持签发后执行 reload 命令，例如 `systemctl reload nginx`。

## 前置条件

- Linux 服务器。
- `python3`。
- `openssl`。
- ZeroSSL API Key。
- 目标 IP 必须是公网可路由 IP。ZeroSSL 不支持私有、保留或内网 IP 证书。

如果使用 `standalone` 模式，续期时服务器的 80 端口必须空闲，并且公网可以访问。

## 快速安装

```bash
git clone https://github.com/pixingzoudaiyuexing/Automated-IP-Certificate-Application.git
cd Automated-IP-Certificate-Application

ZEROSSL_API_KEY="你的 ZeroSSL API Key" \
IP_ADDRESS="你的公网IP" \
VALIDATION_MODE="standalone" \
sudo sh scripts/install.sh
```

安装后会创建：

- `/usr/local/bin/zerossl-ip-renewer`
- `/etc/zerossl-ip-renewer/config.ini`
- `/var/lib/zerossl-ip-renewer/state.json`
- `zerossl-ip-renewer.timer`

## 立即申请一次

```bash
sudo zerossl-ip-renewer --config /etc/zerossl-ip-renewer/config.ini renew --force
```

签发成功后默认证书文件在：

```text
/etc/zerossl-ip-renewer/certs/cert.pem
/etc/zerossl-ip-renewer/certs/chain.pem
/etc/zerossl-ip-renewer/certs/fullchain.pem
/etc/zerossl-ip-renewer/certs/privkey.pem
```

## 配置示例

```ini
[zerossl]
api_key = your_api_key

[certificate]
ip_address = 103.98.149.43
output_dir = /etc/zerossl-ip-renewer/certs
state_file = /var/lib/zerossl-ip-renewer/state.json
validity_days = 90
renew_before_days = 30
key_size = 2048

[validation]
mode = standalone
webroot = /var/www/html
standalone_bind = 0.0.0.0
standalone_port = 80
preflight_check = true
cleanup_validation_file = true

[deploy]
post_issue_command =
```

如果服务器已经有 Nginx 或 Apache 在 80 端口运行，建议改成 `webroot` 模式：

```ini
[validation]
mode = webroot
webroot = /var/www/html
```

## 自动续期

安装脚本会启用 systemd timer：

```bash
systemctl status zerossl-ip-renewer.timer
systemctl list-timers zerossl-ip-renewer.timer
```

手动触发：

```bash
sudo systemctl start zerossl-ip-renewer.service
```

查看日志：

```bash
journalctl -u zerossl-ip-renewer.service -n 100 --no-pager
```

## 给 Nginx 使用

Nginx 配置可以引用：

```nginx
ssl_certificate     /etc/zerossl-ip-renewer/certs/fullchain.pem;
ssl_certificate_key /etc/zerossl-ip-renewer/certs/privkey.pem;
```

然后在配置里加签发后 reload：

```ini
[deploy]
post_issue_command = systemctl reload nginx
```

## 命令

```bash
zerossl-ip-renewer --config /etc/zerossl-ip-renewer/config.ini issue
zerossl-ip-renewer --config /etc/zerossl-ip-renewer/config.ini renew
zerossl-ip-renewer --config /etc/zerossl-ip-renewer/config.ini renew --force
zerossl-ip-renewer --config /etc/zerossl-ip-renewer/config.ini show
```

## 安全说明

不要把真实 API Key 提交到 GitHub。仓库只保留 `config.example.ini`，真实密钥应保存在服务器 `/etc/zerossl-ip-renewer/config.ini`，权限建议为 `600`。

ZeroSSL 的 IP 证书只能使用文件验证。脚本会把验证文件发布到 `/.well-known/pki-validation/`，调用 ZeroSSL 验证接口后等待签发并下载证书。

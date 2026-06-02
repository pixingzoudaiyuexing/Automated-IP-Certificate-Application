# Automated IP Certificate Application

自动申请和续期 ZeroSSL IP 证书的小工具。它使用 ZeroSSL REST API 创建证书，自动生成带 IP SAN 的 CSR，通过 HTTP 文件验证完成签发，然后把 `cert.pem`、`chain.pem`、`fullchain.pem`、`privkey.pem` 安装到本机目录。

适合没有域名、只想给公网 IP 申请 HTTPS 证书的服务器。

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

## 验证模式怎么选

### standalone 模式

适合服务器没有 Nginx/Apache/Caddy 监听 80 端口的场景。脚本在验证期间临时启动一个极小的 HTTP 服务，只响应 ZeroSSL 需要读取的验证文件。

优点是不用配置 Webroot。缺点是续期时 80 端口必须空闲。

### webroot 模式

适合服务器已经有网站或反向代理监听 80 端口的场景。脚本会把验证文件写到：

```text
你的webroot/.well-known/pki-validation/xxxx.txt
```

ZeroSSL 必须能通过下面这种 URL 直接访问该文件，不能跳转到 HTTPS，不能 403，不能 404：

```text
http://你的公网IP/.well-known/pki-validation/xxxx.txt
```

## 快速安装

```bash
git clone https://github.com/pixingzoudaiyuexing/Automated-IP-Certificate-Application.git
cd Automated-IP-Certificate-Application

ZEROSSL_API_KEY="你的 ZeroSSL API Key" \
IP_ADDRESS="你的公网IP" \
VALIDATION_MODE="standalone" \
sudo sh scripts/install.sh
```

如果你的服务器已经有 Web 服务占用 80 端口，使用 `webroot`：

```bash
ZEROSSL_API_KEY="你的 ZeroSSL API Key" \
IP_ADDRESS="你的公网IP" \
VALIDATION_MODE="webroot" \
WEBROOT="/var/www/html" \
POST_ISSUE_COMMAND="systemctl reload nginx" \
sudo sh scripts/install.sh
```

安装后会创建：

- `/usr/local/bin/zerossl-ip-renewer`
- `/etc/zerossl-ip-renewer/config.ini`
- `/var/lib/zerossl-ip-renewer/state.json`
- `zerossl-ip-renewer.timer`

真实 API Key 只会写入服务器上的 `/etc/zerossl-ip-renewer/config.ini`，不会写进仓库。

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

查看当前证书：

```bash
sudo zerossl-ip-renewer --config /etc/zerossl-ip-renewer/config.ini show
```

你应该能看到类似：

```text
subject=CN = 你的公网IP
X509v3 Subject Alternative Name:
    IP Address:你的公网IP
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

常用配置说明：

- `api_key`：ZeroSSL Developer 页面里的 REST API Key。
- `ip_address`：要申请证书的公网 IP。
- `output_dir`：证书输出目录。
- `renew_before_days`：剩余多少天以内触发重新申请，默认 30。
- `mode`：`standalone` 或 `webroot`。
- `preflight_check`：提交 ZeroSSL 验证前，脚本自己先访问验证文件，避免白白消耗验证请求。
- `post_issue_command`：证书安装成功后执行的命令，比如 reload Nginx。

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

关闭自动续期：

```bash
sudo systemctl disable --now zerossl-ip-renewer.timer
```

重新开启：

```bash
sudo systemctl enable --now zerossl-ip-renewer.timer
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

如果你用的是 Docker Nginx，可以把 `post_issue_command` 改成：

```ini
[deploy]
post_issue_command = docker exec nginx nginx -s reload
```

具体容器名按你的实际环境替换。

## 给宝塔使用

如果你已经在宝塔创建了站点，比如站点名是 `103.98.149.43`，程序可以自动完成这些事：

- 自动读取宝塔站点根目录。
- 把证书写入宝塔站点 SSL 目录。
- 在宝塔 Nginx 站点配置的 `#SSL-START` / `#SSL-END` 区域写入证书配置。
- 写入宝塔常见的 `info.json`，方便面板识别证书信息。
- 先执行 Nginx 配置测试，测试失败会恢复原配置。
- 签发成功后 reload 宝塔 Nginx。

### 宝塔一键安装示例

```bash
git clone https://github.com/pixingzoudaiyuexing/Automated-IP-Certificate-Application.git
cd Automated-IP-Certificate-Application

ZEROSSL_API_KEY="你的 ZeroSSL API Key" \
IP_ADDRESS="103.98.149.43" \
BAOTA_ENABLED="true" \
BAOTA_SITE="103.98.149.43" \
sudo sh scripts/install.sh
```

### 已安装后启用宝塔模式

编辑配置：

```bash
sudo nano /etc/zerossl-ip-renewer/config.ini
```

建议这样配置：

```ini
[certificate]
ip_address = 103.98.149.43
state_file = /var/lib/zerossl-ip-renewer/state.json
validity_days = 90
renew_before_days = 30
key_size = 2048

[validation]
mode = webroot
preflight_check = true
cleanup_validation_file = true

[baota]
enabled = true
site_name = 103.98.149.43
panel_root = /www/server/panel
webroot = auto
cert_dir = auto
update_nginx_ssl = true
write_info_json = true
nginx_test_command = /www/server/nginx/sbin/nginx -t
reload_command = /etc/init.d/nginx reload
```

`webroot = auto` 会从下面的宝塔站点配置里读取 `root`：

```text
/www/server/panel/vhost/nginx/103.98.149.43.conf
```

`cert_dir = auto` 会优先写入：

```text
/www/server/panel/vhost/ssl/103.98.149.43/
```

生成的证书文件：

```text
/www/server/panel/vhost/ssl/103.98.149.43/fullchain.pem
/www/server/panel/vhost/ssl/103.98.149.43/privkey.pem
/www/server/panel/vhost/ssl/103.98.149.43/cert.pem
/www/server/panel/vhost/ssl/103.98.149.43/chain.pem
/www/server/panel/vhost/ssl/103.98.149.43/info.json
```

立即申请并写入宝塔：

```bash
sudo zerossl-ip-renewer --config /etc/zerossl-ip-renewer/config.ini renew --force
```

查看状态：

```bash
sudo zerossl-ip-renewer --config /etc/zerossl-ip-renewer/config.ini show
```

检查 Nginx：

```bash
sudo /www/server/nginx/sbin/nginx -t
sudo /etc/init.d/nginx reload
```

后续自动续期仍然由 systemd timer 负责：

```bash
systemctl status zerossl-ip-renewer.timer
```

## 命令

```bash
zerossl-ip-renewer --config /etc/zerossl-ip-renewer/config.ini issue
zerossl-ip-renewer --config /etc/zerossl-ip-renewer/config.ini renew
zerossl-ip-renewer --config /etc/zerossl-ip-renewer/config.ini renew --force
zerossl-ip-renewer --config /etc/zerossl-ip-renewer/config.ini show
```

命令区别：

- `issue`：不检查旧证书，直接申请一张新证书。
- `renew`：只有旧证书快过期才申请。
- `renew --force`：强制续期，适合首次签发或手动测试。
- `show`：查看证书文件、状态文件和 OpenSSL 解析结果。

## 常见问题

### 80 端口被占用

`standalone` 模式需要监听 80 端口。如果报端口占用，可以查看：

```bash
sudo ss -ltnp | grep ':80'
```

如果已有 Nginx/Apache，占用是正常的，改用 `webroot` 模式。

### 验证文件 404

确认 ZeroSSL 要访问的路径能返回 200：

```bash
curl -i http://你的公网IP/.well-known/pki-validation/文件名.txt
```

ZeroSSL 文件验证要求 HTTP 200，重定向、403、404 都可能失败。

### 申请 IP 证书失败

确认目标 IP 是公网 IP，不是这些类型：

- `10.0.0.0/8`
- `172.16.0.0/12`
- `192.168.0.0/16`
- `127.0.0.0/8`
- 其他保留、内网、不可路由地址

### API Key 放哪里

推荐放在：

```text
/etc/zerossl-ip-renewer/config.ini
```

并设置权限：

```bash
sudo chmod 600 /etc/zerossl-ip-renewer/config.ini
```

也可以不写配置，运行时用环境变量：

```bash
sudo ZEROSSL_API_KEY="你的 ZeroSSL API Key" \
  zerossl-ip-renewer --ip "你的公网IP" renew --force
```

## 安全说明

不要把真实 API Key 提交到 GitHub。仓库只保留 `config.example.ini`，真实密钥应保存在服务器 `/etc/zerossl-ip-renewer/config.ini`，权限建议为 `600`。

ZeroSSL 的 IP 证书只能使用文件验证。脚本会把验证文件发布到 `/.well-known/pki-validation/`，调用 ZeroSSL 验证接口后等待签发并下载证书。

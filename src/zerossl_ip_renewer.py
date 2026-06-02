#!/usr/bin/env python3
"""
ZeroSSL IP certificate issuer/renewer.

This tool automates ZeroSSL REST API certificate creation, HTTP file validation,
certificate download, local installation, and periodic renewal checks.
"""

from __future__ import annotations

import argparse
import configparser
import contextlib
import datetime as dt
import http.server
import ipaddress
import json
import os
import re
import shutil
import socketserver
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, Iterable, List, Mapping, Optional, Tuple


DEFAULT_CONFIG = "/etc/zerossl-ip-renewer/config.ini"
API_BASE = "https://api.zerossl.com"
USER_AGENT = "zerossl-ip-renewer/1.0"


class AppError(RuntimeError):
    """Human-readable operational error."""


class ApiError(AppError):
    """ZeroSSL API error with parsed detail."""


def log(message: str) -> None:
    now = dt.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    print(f"[{now}] {message}", flush=True)


def redacted(value: str) -> str:
    if not value:
        return ""
    if len(value) <= 8:
        return "*" * len(value)
    return f"{value[:4]}...{value[-4:]}"


def parse_bool(value: str, default: bool = False) -> bool:
    if value is None:
        return default
    return str(value).strip().lower() in {"1", "true", "yes", "y", "on"}


def parse_int(value: str, default: int) -> int:
    if value is None or str(value).strip() == "":
        return default
    return int(str(value).strip())


def require_public_ip(value: str) -> str:
    try:
        ip = ipaddress.ip_address(value)
    except ValueError as exc:
        raise AppError(f"Invalid IP address: {value}") from exc
    if not ip.is_global:
        raise AppError(
            f"ZeroSSL IP certificates require a public routable IP address, got: {value}"
        )
    return str(ip)


@dataclass(frozen=True)
class BaotaConfig:
    enabled: bool
    site_name: str
    panel_root: Path
    nginx_conf: Path
    webroot: Path
    cert_dir: Path
    update_nginx_ssl: bool
    write_info_json: bool
    nginx_test_command: str
    reload_command: str


@dataclass(frozen=True)
class AppConfig:
    api_key: str
    ip_address: str
    output_dir: Path
    state_file: Path
    validity_days: int
    renew_before_days: int
    key_size: int
    validation_mode: str
    webroot: Optional[Path]
    standalone_bind: str
    standalone_port: int
    preflight_check: bool
    issue_timeout_seconds: int
    poll_interval_seconds: int
    post_issue_command: str
    cleanup_validation_file: bool
    baota: Optional[BaotaConfig]

    @property
    def cert_path(self) -> Path:
        return self.output_dir / "cert.pem"

    @property
    def chain_path(self) -> Path:
        return self.output_dir / "chain.pem"

    @property
    def fullchain_path(self) -> Path:
        return self.output_dir / "fullchain.pem"

    @property
    def privkey_path(self) -> Path:
        return self.output_dir / "privkey.pem"


def read_config(path: Path, args: argparse.Namespace) -> AppConfig:
    parser = configparser.ConfigParser()
    parser.read_dict(
        {
            "zerossl": {"api_key": ""},
            "certificate": {
                "ip_address": "",
                "output_dir": "/etc/zerossl-ip-renewer/certs",
                "state_file": "/var/lib/zerossl-ip-renewer/state.json",
                "validity_days": "90",
                "renew_before_days": "30",
                "key_size": "2048",
            },
            "validation": {
                "mode": "standalone",
                "webroot": "/var/www/html",
                "standalone_bind": "0.0.0.0",
                "standalone_port": "80",
                "preflight_check": "true",
                "cleanup_validation_file": "true",
            },
            "runtime": {
                "issue_timeout_seconds": "900",
                "poll_interval_seconds": "15",
            },
            "deploy": {"post_issue_command": ""},
            "baota": {
                "enabled": "false",
                "site_name": "",
                "panel_root": "/www/server/panel",
                "webroot": "auto",
                "cert_dir": "auto",
                "update_nginx_ssl": "true",
                "write_info_json": "true",
                "nginx_test_command": "/www/server/nginx/sbin/nginx -t",
                "reload_command": "/etc/init.d/nginx reload",
            },
        }
    )
    if path.exists():
        parser.read(path)

    def cfg(section: str, key: str) -> str:
        return parser.get(section, key, fallback="")

    api_key = (
        args.api_key
        or os.environ.get("ZEROSSL_API_KEY")
        or cfg("zerossl", "api_key")
    ).strip()
    if not api_key:
        raise AppError(
            "Missing ZeroSSL API key. Set ZEROSSL_API_KEY or zerossl.api_key in config."
        )

    ip_address = (args.ip_address or cfg("certificate", "ip_address")).strip()
    if not ip_address:
        raise AppError("Missing certificate IP address. Use --ip or certificate.ip_address.")
    ip_address = require_public_ip(ip_address)

    baota_enabled = bool(args.baota) or parse_bool(cfg("baota", "enabled"), False)
    baota_config = build_baota_config(parser, args, ip_address) if baota_enabled else None

    validation_mode = (args.validation_mode or cfg("validation", "mode")).strip().lower()
    if baota_config:
        validation_mode = "webroot"
    if validation_mode not in {"standalone", "webroot"}:
        raise AppError("validation.mode must be either 'standalone' or 'webroot'.")

    output_dir = Path(args.output_dir or cfg("certificate", "output_dir")).expanduser()
    state_file = Path(args.state_file or cfg("certificate", "state_file")).expanduser()
    webroot_value = args.webroot or cfg("validation", "webroot")
    webroot = Path(webroot_value).expanduser() if webroot_value else None
    if baota_config:
        output_dir = baota_config.cert_dir
        webroot = baota_config.webroot

    post_issue_command = cfg("deploy", "post_issue_command").strip()
    if baota_config and not post_issue_command:
        post_issue_command = baota_config.reload_command

    return AppConfig(
        api_key=api_key,
        ip_address=ip_address,
        output_dir=output_dir,
        state_file=state_file,
        validity_days=parse_int(cfg("certificate", "validity_days"), 90),
        renew_before_days=parse_int(cfg("certificate", "renew_before_days"), 30),
        key_size=parse_int(cfg("certificate", "key_size"), 2048),
        validation_mode=validation_mode,
        webroot=webroot,
        standalone_bind=cfg("validation", "standalone_bind") or "0.0.0.0",
        standalone_port=parse_int(cfg("validation", "standalone_port"), 80),
        preflight_check=parse_bool(cfg("validation", "preflight_check"), True),
        issue_timeout_seconds=parse_int(cfg("runtime", "issue_timeout_seconds"), 900),
        poll_interval_seconds=parse_int(cfg("runtime", "poll_interval_seconds"), 15),
        post_issue_command=post_issue_command,
        cleanup_validation_file=parse_bool(
            cfg("validation", "cleanup_validation_file"), True
        ),
        baota=baota_config,
    )


def build_baota_config(
    parser: configparser.ConfigParser, args: argparse.Namespace, ip_address: str
) -> BaotaConfig:
    def cfg(key: str) -> str:
        return parser.get("baota", key, fallback="")

    site_name = (args.baota_site or cfg("site_name") or ip_address).strip()
    panel_root = Path(cfg("panel_root") or "/www/server/panel").expanduser()
    nginx_conf = panel_root / "vhost" / "nginx" / f"{site_name}.conf"
    if not nginx_conf.exists():
        raise AppError(f"Baota site Nginx config not found: {nginx_conf}")

    webroot_value = (cfg("webroot") or "auto").strip()
    if webroot_value.lower() == "auto":
        webroot = parse_nginx_root(nginx_conf.read_text(encoding="utf-8"))
        if webroot is None:
            raise AppError(f"Could not detect Baota webroot from {nginx_conf}")
    else:
        webroot = Path(webroot_value).expanduser()

    cert_dir_value = (cfg("cert_dir") or "auto").strip()
    if cert_dir_value.lower() == "auto":
        ssl_root = panel_root / "vhost" / "ssl"
        cert_root = panel_root / "vhost" / "cert"
        if (ssl_root / site_name).exists() or ssl_root.exists():
            cert_dir = ssl_root / site_name
        else:
            cert_dir = cert_root / site_name
    else:
        cert_dir = Path(cert_dir_value).expanduser()

    return BaotaConfig(
        enabled=True,
        site_name=site_name,
        panel_root=panel_root,
        nginx_conf=nginx_conf,
        webroot=webroot,
        cert_dir=cert_dir,
        update_nginx_ssl=parse_bool(cfg("update_nginx_ssl"), True),
        write_info_json=parse_bool(cfg("write_info_json"), True),
        nginx_test_command=cfg("nginx_test_command") or "/www/server/nginx/sbin/nginx -t",
        reload_command=cfg("reload_command") or "/etc/init.d/nginx reload",
    )


def format_api_error(payload: object, fallback: str) -> str:
    if isinstance(payload, dict):
        error = payload.get("error")
        if isinstance(error, dict):
            parts = []
            if error.get("type"):
                parts.append(str(error["type"]))
            if error.get("code"):
                parts.append(f"code={error['code']}")
            if error.get("info"):
                parts.append(str(error["info"]))
            if error.get("details"):
                parts.append(f"details={json.dumps(error['details'], ensure_ascii=False)}")
            return "; ".join(parts) or fallback
        if payload.get("success") is False:
            return json.dumps(payload, ensure_ascii=False)
    return fallback


class ZeroSslClient:
    def __init__(self, api_key: str, timeout: int = 45) -> None:
        self.api_key = api_key
        self.timeout = timeout

    def request(
        self, method: str, path: str, data: Optional[Mapping[str, str]] = None
    ) -> object:
        query = urllib.parse.urlencode({"access_key": self.api_key})
        url = f"{API_BASE}{path}?{query}"
        body = None
        headers = {"User-Agent": USER_AGENT}
        if data is not None:
            body = urllib.parse.urlencode(data).encode("utf-8")
            headers["Content-Type"] = "application/x-www-form-urlencoded"
        req = urllib.request.Request(url, data=body, method=method, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as response:
                raw = response.read()
                content_type = response.headers.get("content-type", "")
        except urllib.error.HTTPError as exc:
            raw = exc.read()
            payload = decode_response(raw, exc.headers.get("content-type", ""))
            raise ApiError(format_api_error(payload, f"HTTP {exc.code} from ZeroSSL")) from exc
        except urllib.error.URLError as exc:
            raise ApiError(f"Unable to reach ZeroSSL API: {exc.reason}") from exc

        payload = decode_response(raw, content_type)
        if isinstance(payload, dict) and (
            payload.get("success") is False or payload.get("error")
        ):
            raise ApiError(format_api_error(payload, "ZeroSSL API returned an error"))
        return payload

    def create_certificate(
        self, ip_address: str, csr_pem: str, validity_days: int
    ) -> Dict[str, object]:
        payload = self.request(
            "POST",
            "/certificates",
            {
                "certificate_domains": ip_address,
                "certificate_csr": csr_pem,
                "certificate_validity_days": str(validity_days),
                "strict_domains": "1",
            },
        )
        if not isinstance(payload, dict):
            raise ApiError("Unexpected create-certificate response from ZeroSSL.")
        return payload

    def verify_http(self, certificate_id: str) -> Dict[str, object]:
        payload = self.request(
            "POST",
            f"/certificates/{urllib.parse.quote(certificate_id)}/challenges",
            {"validation_method": "HTTP_CSR_HASH"},
        )
        if not isinstance(payload, dict):
            raise ApiError("Unexpected verify response from ZeroSSL.")
        return payload

    def get_certificate(self, certificate_id: str) -> Dict[str, object]:
        payload = self.request(
            "GET", f"/certificates/{urllib.parse.quote(certificate_id)}"
        )
        if not isinstance(payload, dict):
            raise ApiError("Unexpected get-certificate response from ZeroSSL.")
        return payload

    def download_certificate(self, certificate_id: str) -> Dict[str, str]:
        payload = self.request(
            "GET",
            f"/certificates/{urllib.parse.quote(certificate_id)}/download/json",
        )
        if not isinstance(payload, dict):
            raise ApiError("Unexpected download response from ZeroSSL.")
        cert = payload.get("certificate.crt")
        chain = payload.get("ca_bundle.crt")
        if not isinstance(cert, str) or not isinstance(chain, str):
            raise ApiError("Download response did not contain certificate.crt and ca_bundle.crt.")
        return {"certificate.crt": cert, "ca_bundle.crt": chain}


def decode_response(raw: bytes, content_type: str) -> object:
    text = raw.decode("utf-8", errors="replace")
    if "json" in content_type.lower() or text.lstrip().startswith(("{", "[")):
        try:
            return json.loads(text)
        except json.JSONDecodeError:
            return text
    return text


def run_command(
    cmd: List[str],
    *,
    cwd: Optional[Path] = None,
    input_text: Optional[str] = None,
    check: bool = True,
) -> subprocess.CompletedProcess:
    proc = subprocess.run(
        cmd,
        cwd=str(cwd) if cwd else None,
        input=input_text,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    if check and proc.returncode != 0:
        detail = proc.stderr.strip() or proc.stdout.strip() or f"exit code {proc.returncode}"
        raise AppError(f"Command failed: {' '.join(cmd)}\n{detail}")
    return proc


def generate_key_and_csr(
    ip_address: str, key_size: int, workdir: Path
) -> Tuple[Path, Path, str]:
    if key_size not in {2048, 4096}:
        raise AppError("key_size must be 2048 or 4096.")
    key_path = workdir / "privkey.pem"
    csr_path = workdir / "request.csr"
    config_path = workdir / "openssl-ip.cnf"
    config_path.write_text(
        "\n".join(
            [
                "[req]",
                "prompt = no",
                "default_md = sha256",
                f"default_bits = {key_size}",
                "distinguished_name = dn",
                "req_extensions = req_ext",
                "",
                "[dn]",
                f"CN = {ip_address}",
                "",
                "[req_ext]",
                "subjectAltName = @alt_names",
                "",
                "[alt_names]",
                f"IP.1 = {ip_address}",
                "",
            ]
        ),
        encoding="utf-8",
    )
    run_command(
        [
            "openssl",
            "req",
            "-new",
            "-newkey",
            f"rsa:{key_size}",
            "-nodes",
            "-keyout",
            str(key_path),
            "-out",
            str(csr_path),
            "-config",
            str(config_path),
        ]
    )
    os.chmod(key_path, 0o600)
    csr_pem = csr_path.read_text(encoding="utf-8")
    return key_path, csr_path, csr_pem


@dataclass(frozen=True)
class Challenge:
    url: str
    path: str
    filename: str
    content: str


def extract_challenge(certificate: Mapping[str, object], ip_address: str) -> Challenge:
    validation = certificate.get("validation")
    if not isinstance(validation, dict):
        raise ApiError("Certificate response did not contain validation information.")
    methods = validation.get("other_methods")
    if not isinstance(methods, dict) or not methods:
        raise ApiError("Certificate response did not contain HTTP validation methods.")

    selected = methods.get(ip_address)
    if not isinstance(selected, dict):
        for candidate in methods.values():
            if not isinstance(candidate, dict):
                continue
            url = candidate.get("file_validation_url_http")
            if isinstance(url, str) and urllib.parse.urlparse(url).hostname == ip_address:
                selected = candidate
                break
    if not isinstance(selected, dict):
        raise ApiError(f"Could not find HTTP file validation data for {ip_address}.")

    url = selected.get("file_validation_url_http")
    content_lines = selected.get("file_validation_content")
    if not isinstance(url, str) or not isinstance(content_lines, list):
        raise ApiError("HTTP validation URL/content missing from ZeroSSL response.")
    parsed = urllib.parse.urlparse(url)
    filename = Path(parsed.path).name
    if not parsed.path or not filename:
        raise ApiError(f"Invalid ZeroSSL validation URL: {url}")
    content = "\n".join(str(line) for line in content_lines) + "\n"
    return Challenge(url=url, path=parsed.path, filename=filename, content=content)


class QuietChallengeHandler(http.server.BaseHTTPRequestHandler):
    challenge_files: Dict[str, bytes] = {}

    def do_GET(self) -> None:  # noqa: N802 - stdlib handler API
        request_path = urllib.parse.urlparse(self.path).path
        body = self.challenge_files.get(request_path)
        if body is None:
            self.send_response(404)
            self.end_headers()
            self.wfile.write(b"not found\n")
            return
        self.send_response(200)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt: str, *args: object) -> None:
        return


class ThreadingReusableTCPServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    allow_reuse_address = True
    daemon_threads = True


@contextlib.contextmanager
def standalone_publisher(config: AppConfig, challenge: Challenge) -> Iterable[None]:
    class Handler(QuietChallengeHandler):
        challenge_files = {challenge.path: challenge.content.encode("utf-8")}

    server = ThreadingReusableTCPServer(
        (config.standalone_bind, config.standalone_port), Handler
    )
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    log(
        f"Serving validation file on {config.standalone_bind}:{config.standalone_port}"
    )
    try:
        yield
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)
        log("Stopped standalone validation server")


@contextlib.contextmanager
def webroot_publisher(config: AppConfig, challenge: Challenge) -> Iterable[None]:
    if config.webroot is None:
        raise AppError("validation.webroot is required when validation.mode=webroot.")
    target = config.webroot / ".well-known" / "pki-validation" / challenge.filename
    target.parent.mkdir(parents=True, exist_ok=True)
    write_atomic(target, challenge.content, 0o644)
    log(f"Wrote validation file: {target}")
    try:
        yield
    finally:
        if config.cleanup_validation_file:
            with contextlib.suppress(FileNotFoundError):
                target.unlink()
                log(f"Removed validation file: {target}")


def publish_validation_file(config: AppConfig, challenge: Challenge):
    if config.validation_mode == "standalone":
        return standalone_publisher(config, challenge)
    return webroot_publisher(config, challenge)


def preflight_check(challenge: Challenge) -> None:
    log(f"Checking public validation URL: {challenge.url}")
    req = urllib.request.Request(challenge.url, headers={"User-Agent": USER_AGENT})
    try:
        with urllib.request.urlopen(req, timeout=20) as response:
            status = response.status
            body = response.read().decode("utf-8", errors="replace")
    except Exception as exc:  # noqa: BLE001 - preserve operational detail
        raise AppError(f"Validation preflight failed for {challenge.url}: {exc}") from exc
    if status != 200:
        raise AppError(f"Validation preflight expected HTTP 200, got {status}.")
    if body.strip() != challenge.content.strip():
        raise AppError("Validation preflight succeeded but file content did not match.")
    log("Validation preflight OK")


def write_atomic(path: Path, content: str, mode: int) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(ensure_trailing_newline(content))
        os.chmod(tmp_name, mode)
        os.replace(tmp_name, path)
    finally:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(tmp_name)


def ensure_trailing_newline(content: str) -> str:
    return content if content.endswith("\n") else f"{content}\n"


def parse_nginx_root(config_text: str) -> Optional[Path]:
    for line in config_text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if stripped.startswith("root "):
            value = stripped[5:].split(";", 1)[0].strip().strip("'\"")
            return Path(value)
    return None


def nginx_text_has_listen_443(config_text: str) -> bool:
    for line in config_text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if stripped.startswith("listen ") and re.search(r"(^|\s)443(\s|;)", stripped):
            return True
    return False


def render_baota_ssl_block(
    fullchain_path: Path, privkey_path: Path, include_listen_443: bool
) -> str:
    lines = [
        "    #SSL-START SSL相关配置，请勿删除或修改下一行带注释的404规则",
        "    #error_page 404/404.html;",
    ]
    if include_listen_443:
        lines.append("    listen 443 ssl;")
    lines.extend(
        [
            f"    ssl_certificate    {fullchain_path};",
            f"    ssl_certificate_key    {privkey_path};",
            "    ssl_protocols TLSv1.2 TLSv1.3;",
            "    ssl_ciphers EECDH+CHACHA20:EECDH+AES128:RSA+AES128:EECDH+AES256:RSA+AES256:!MD5;",
            "    ssl_prefer_server_ciphers on;",
            "    ssl_session_cache shared:SSL:10m;",
            "    ssl_session_timeout 10m;",
            "    error_page 497  https://$host$request_uri;",
            "    #SSL-END",
        ]
    )
    return "\n".join(lines)


def update_baota_ssl_block(
    config_text: str, fullchain_path: Path, privkey_path: Path
) -> str:
    start_marker = "#SSL-START"
    end_marker = "#SSL-END"
    start = config_text.find(start_marker)
    end = config_text.find(end_marker)
    if start == -1 or end == -1 or end < start:
        raise AppError("Baota Nginx config does not contain #SSL-START/#SSL-END markers.")

    line_start = config_text.rfind("\n", 0, start) + 1
    line_end = config_text.find("\n", end)
    if line_end == -1:
        line_end = len(config_text)
    else:
        line_end += 1

    outside_text = config_text[:line_start] + config_text[line_end:]
    include_listen_443 = not nginx_text_has_listen_443(outside_text)
    ssl_block = render_baota_ssl_block(
        fullchain_path, privkey_path, include_listen_443
    )
    return config_text[:line_start] + ssl_block + "\n" + config_text[line_end:]


def backup_existing(output_dir: Path, names: Iterable[str]) -> Optional[Path]:
    existing = [output_dir / name for name in names if (output_dir / name).exists()]
    if not existing:
        return None
    timestamp = dt.datetime.utcnow().strftime("%Y%m%d%H%M%S")
    backup_dir = output_dir / "backups" / timestamp
    backup_dir.mkdir(parents=True, exist_ok=True)
    for path in existing:
        shutil.copy2(path, backup_dir / path.name)
    return backup_dir


def parse_openssl_time(value: str) -> Optional[dt.datetime]:
    try:
        return dt.datetime.strptime(value.strip(), "%b %d %H:%M:%S %Y %Z")
    except ValueError:
        return None


def extract_x509_name_field(line: str, field: str) -> str:
    match = re.search(rf"(?:^|, )\s*{re.escape(field)}\s*=\s*([^,]+)", line)
    return match.group(1).strip() if match else ""


def build_baota_info_json(config: AppConfig) -> Dict[str, object]:
    proc = run_command(
        [
            "openssl",
            "x509",
            "-in",
            str(config.cert_path),
            "-noout",
            "-issuer",
            "-subject",
            "-startdate",
            "-enddate",
        ]
    )
    issuer = ""
    issuer_o = ""
    subject = config.ip_address
    not_before = None
    not_after = None
    for line in proc.stdout.splitlines():
        if line.startswith("issuer="):
            issuer_line = line[len("issuer=") :]
            issuer = extract_x509_name_field(issuer_line, "CN") or issuer_line.strip()
            issuer_o = extract_x509_name_field(issuer_line, "O")
        elif line.startswith("subject="):
            subject_line = line[len("subject=") :]
            subject = extract_x509_name_field(subject_line, "CN") or subject_line.strip()
        elif line.startswith("notBefore="):
            not_before = parse_openssl_time(line.split("=", 1)[1])
        elif line.startswith("notAfter="):
            not_after = parse_openssl_time(line.split("=", 1)[1])

    today = dt.datetime.utcnow().date()
    endtime = max((not_after.date() - today).days, 0) if not_after else 0
    return {
        "issuer": issuer or "ZeroSSL",
        "issuer_O": issuer_o or "ZeroSSL",
        "notAfter": not_after.date().isoformat() if not_after else "",
        "notBefore": not_before.date().isoformat() if not_before else "",
        "dns": [config.ip_address],
        "subject": subject,
        "endtime": endtime,
    }


def run_shell_checked(command: str, label: str) -> None:
    proc = subprocess.run(
        command,
        shell=True,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    if proc.returncode != 0:
        detail = proc.stderr.strip() or proc.stdout.strip() or str(proc.returncode)
        raise AppError(f"{label} failed: {detail}")


def apply_baota_integration(config: AppConfig) -> None:
    baota = config.baota
    if not baota:
        return
    if baota.write_info_json:
        info = build_baota_info_json(config)
        info_path = baota.cert_dir / "info.json"
        write_atomic(info_path, json.dumps(info, ensure_ascii=False), 0o644)
        log(f"Wrote Baota SSL info: {info_path}")

    if not baota.update_nginx_ssl:
        return

    original = baota.nginx_conf.read_text(encoding="utf-8")
    updated = update_baota_ssl_block(original, config.fullchain_path, config.privkey_path)
    if updated == original:
        log("Baota Nginx SSL block already up to date")
        return

    timestamp = dt.datetime.utcnow().strftime("%Y%m%d%H%M%S")
    backup_path = baota.nginx_conf.with_suffix(
        baota.nginx_conf.suffix + f".zerossl-bak-{timestamp}"
    )
    shutil.copy2(baota.nginx_conf, backup_path)
    mode = baota.nginx_conf.stat().st_mode & 0o777
    try:
        write_atomic(baota.nginx_conf, updated, mode)
        run_shell_checked(baota.nginx_test_command, "Baota Nginx config test")
    except Exception:
        shutil.copy2(backup_path, baota.nginx_conf)
        raise
    log(f"Updated Baota Nginx SSL config: {baota.nginx_conf}")
    log(f"Baota Nginx config backup: {backup_path}")


def install_certificate_files(
    config: AppConfig,
    private_key: Path,
    certificate_pem: str,
    chain_pem: str,
    certificate_id: str,
    api_certificate: Mapping[str, object],
) -> None:
    config.output_dir.mkdir(parents=True, exist_ok=True)
    backup_dir = backup_existing(
        config.output_dir, ["cert.pem", "chain.pem", "fullchain.pem", "privkey.pem"]
    )
    if backup_dir:
        log(f"Backed up existing certificate files to {backup_dir}")

    cert_pem = ensure_trailing_newline(certificate_pem)
    chain = ensure_trailing_newline(chain_pem)
    write_atomic(config.cert_path, cert_pem, 0o644)
    write_atomic(config.chain_path, chain, 0o644)
    write_atomic(config.fullchain_path, cert_pem + chain, 0o644)
    write_atomic(config.privkey_path, private_key.read_text(encoding="utf-8"), 0o600)
    log(f"Installed certificate files in {config.output_dir}")

    state = {
        "certificate_id": certificate_id,
        "ip_address": config.ip_address,
        "status": api_certificate.get("status"),
        "created": api_certificate.get("created"),
        "expires": api_certificate.get("expires"),
        "installed_at_utc": dt.datetime.utcnow().replace(microsecond=0).isoformat() + "Z",
        "output_dir": str(config.output_dir),
        "files": {
            "cert": str(config.cert_path),
            "chain": str(config.chain_path),
            "fullchain": str(config.fullchain_path),
            "privkey": str(config.privkey_path),
        },
    }
    write_atomic(config.state_file, json.dumps(state, indent=2, ensure_ascii=False), 0o600)
    log(f"Wrote state file: {config.state_file}")


def run_post_issue_command(config: AppConfig) -> None:
    if not config.post_issue_command:
        return
    env = os.environ.copy()
    env.update(
        {
            "ZEROSSL_CERT_DIR": str(config.output_dir),
            "ZEROSSL_IP_ADDRESS": config.ip_address,
            "ZEROSSL_FULLCHAIN": str(config.fullchain_path),
            "ZEROSSL_PRIVKEY": str(config.privkey_path),
        }
    )
    log("Running post-issue command")
    proc = subprocess.run(
        config.post_issue_command,
        shell=True,
        env=env,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    if proc.returncode != 0:
        raise AppError(
            "post_issue_command failed: "
            + (proc.stderr.strip() or proc.stdout.strip() or str(proc.returncode))
        )
    if proc.stdout.strip():
        log(proc.stdout.strip())


def wait_until_issued(
    client: ZeroSslClient, certificate_id: str, timeout_seconds: int, interval_seconds: int
) -> Dict[str, object]:
    deadline = time.monotonic() + timeout_seconds
    last_status = ""
    while True:
        certificate = client.get_certificate(certificate_id)
        status = str(certificate.get("status", ""))
        if status != last_status:
            log(f"ZeroSSL certificate status: {status}")
            last_status = status
        if status == "issued":
            return certificate
        if status in {"cancelled", "revoked", "expired"}:
            raise ApiError(f"Certificate entered terminal status: {status}")
        if time.monotonic() >= deadline:
            raise ApiError(
                f"Timed out waiting for certificate issuance. Last status: {status}"
            )
        time.sleep(interval_seconds)


def issue_certificate(config: AppConfig) -> None:
    log(
        "Starting ZeroSSL IP certificate issue "
        f"for {config.ip_address} using API key {redacted(config.api_key)}"
    )
    client = ZeroSslClient(config.api_key)
    with tempfile.TemporaryDirectory(prefix="zerossl-ip-") as tmp:
        workdir = Path(tmp)
        private_key, _, csr_pem = generate_key_and_csr(
            config.ip_address, config.key_size, workdir
        )
        log("Generated fresh private key and CSR")

        certificate = client.create_certificate(
            config.ip_address, csr_pem, config.validity_days
        )
        certificate_id = str(certificate.get("id") or "")
        if not certificate_id:
            raise ApiError("Create-certificate response did not include an id.")
        log(f"Created ZeroSSL certificate draft: {certificate_id}")

        challenge = extract_challenge(certificate, config.ip_address)
        with publish_validation_file(config, challenge):
            if config.preflight_check:
                preflight_check(challenge)
            client.verify_http(certificate_id)
            log("Submitted HTTP file validation challenge")
            issued = wait_until_issued(
                client,
                certificate_id,
                config.issue_timeout_seconds,
                config.poll_interval_seconds,
            )
            downloaded = client.download_certificate(certificate_id)
            install_certificate_files(
                config,
                private_key,
                downloaded["certificate.crt"],
                downloaded["ca_bundle.crt"],
                certificate_id,
                issued,
            )
            apply_baota_integration(config)
        verify_installed_certificate(config)
        run_post_issue_command(config)
        log("Certificate issue completed successfully")


def certificate_needs_renewal(config: AppConfig) -> bool:
    cert_path = config.fullchain_path
    if not cert_path.exists():
        log(f"No installed certificate found at {cert_path}")
        return True
    seconds = config.renew_before_days * 24 * 60 * 60
    proc = run_command(
        ["openssl", "x509", "-in", str(cert_path), "-noout", "-checkend", str(seconds)],
        check=False,
    )
    if proc.returncode == 0:
        log(
            f"Installed certificate is valid for more than {config.renew_before_days} days"
        )
        return False
    log(f"Installed certificate expires within {config.renew_before_days} days")
    return True


def renew_certificate(config: AppConfig, force: bool) -> None:
    if force or certificate_needs_renewal(config):
        if force:
            log("Forced renewal requested")
        issue_certificate(config)
    else:
        log("Renewal skipped")


def verify_installed_certificate(config: AppConfig) -> None:
    run_command(["openssl", "x509", "-in", str(config.cert_path), "-noout"])
    proc = run_command(
        [
            "openssl",
            "x509",
            "-in",
            str(config.cert_path),
            "-noout",
            "-subject",
            "-dates",
            "-ext",
            "subjectAltName",
        ]
    )
    output = proc.stdout.strip()
    if config.ip_address not in output:
        raise AppError(
            f"Installed certificate does not appear to contain IP SAN {config.ip_address}."
        )
    log("Installed certificate passed OpenSSL verification checks")


def show_status(config: AppConfig) -> None:
    print(f"IP address: {config.ip_address}")
    print(f"Output dir: {config.output_dir}")
    print(f"Fullchain: {config.fullchain_path}")
    print(f"Private key: {config.privkey_path}")
    if config.baota:
        print(f"Baota site: {config.baota.site_name}")
        print(f"Baota webroot: {config.baota.webroot}")
        print(f"Baota Nginx config: {config.baota.nginx_conf}")
    if config.state_file.exists():
        print(f"State file: {config.state_file}")
        print(config.state_file.read_text(encoding="utf-8").strip())
    if config.fullchain_path.exists():
        proc = run_command(
            [
                "openssl",
                "x509",
                "-in",
                str(config.fullchain_path),
                "-noout",
                "-subject",
                "-issuer",
                "-dates",
                "-ext",
                "subjectAltName",
            ]
        )
        print(proc.stdout.strip())


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Automatically issue and renew ZeroSSL IP certificates."
    )
    parser.add_argument(
        "--config",
        default=DEFAULT_CONFIG,
        help=f"Config file path. Default: {DEFAULT_CONFIG}",
    )
    parser.add_argument("--api-key", help="ZeroSSL API key. Prefer env/config.")
    parser.add_argument("--ip", dest="ip_address", help="Public IP address to secure.")
    parser.add_argument("--output-dir", help="Certificate output directory.")
    parser.add_argument("--state-file", help="State JSON file path.")
    parser.add_argument("--mode", dest="validation_mode", choices=["standalone", "webroot"])
    parser.add_argument("--webroot", help="Webroot path for webroot validation mode.")
    parser.add_argument(
        "--baota",
        action="store_true",
        help="Enable Baota/BT Panel site integration.",
    )
    parser.add_argument("--baota-site", help="Baota site name. Defaults to --ip.")

    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("issue", help="Always request and install a new certificate.")
    renew = sub.add_parser("renew", help="Renew only when the current cert is near expiry.")
    renew.add_argument("--force", action="store_true", help="Force renewal now.")
    sub.add_parser("show", help="Show installed certificate and state.")
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    try:
        config = read_config(Path(args.config), args)
        if args.command == "issue":
            issue_certificate(config)
        elif args.command == "renew":
            renew_certificate(config, args.force)
        elif args.command == "show":
            show_status(config)
        else:
            parser.error(f"Unknown command: {args.command}")
        return 0
    except AppError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())

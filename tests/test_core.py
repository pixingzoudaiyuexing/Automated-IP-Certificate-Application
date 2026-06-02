import tempfile
import unittest
from pathlib import Path

from src.zerossl_ip_renewer import (
    extract_challenge,
    parse_nginx_root,
    update_baota_ssl_block,
    write_atomic,
)


class CoreTests(unittest.TestCase):
    def test_extract_challenge_for_ip(self):
        certificate = {
            "validation": {
                "other_methods": {
                    "103.98.149.43": {
                        "file_validation_url_http": (
                            "http://103.98.149.43/.well-known/pki-validation/ABC.txt"
                        ),
                        "file_validation_content": ["one", "two", "three"],
                    }
                }
            }
        }

        challenge = extract_challenge(certificate, "103.98.149.43")

        self.assertEqual(challenge.filename, "ABC.txt")
        self.assertEqual(challenge.path, "/.well-known/pki-validation/ABC.txt")
        self.assertEqual(challenge.content, "one\ntwo\nthree\n")

    def test_write_atomic_creates_parent_and_mode(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "nested" / "file.txt"
            write_atomic(path, "hello", 0o600)
            self.assertEqual(path.read_text(), "hello\n")
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)

    def test_parse_nginx_root(self):
        conf = """
server {
    listen 80;
    root /www/wwwroot/103.98.149.43;
}
"""
        self.assertEqual(parse_nginx_root(conf), Path("/www/wwwroot/103.98.149.43"))

    def test_update_baota_ssl_block_adds_listen_443(self):
        conf = """server
{
    listen 80;
    server_name 103.98.149.43;
    root /www/wwwroot/103.98.149.43;
    #SSL-START SSL相关配置，请勿删除或修改下一行带注释的404规则
    #error_page 404/404.html;
    #SSL-END
}
"""
        updated = update_baota_ssl_block(
            conf,
            Path("/www/server/panel/vhost/ssl/103.98.149.43/fullchain.pem"),
            Path("/www/server/panel/vhost/ssl/103.98.149.43/privkey.pem"),
        )
        self.assertIn("listen 443 ssl;", updated)
        self.assertIn("ssl_certificate    /www/server/panel/vhost/ssl/103.98.149.43/fullchain.pem;", updated)
        self.assertIn("ssl_certificate_key    /www/server/panel/vhost/ssl/103.98.149.43/privkey.pem;", updated)
        self.assertIn("root /www/wwwroot/103.98.149.43;", updated)


if __name__ == "__main__":
    unittest.main()

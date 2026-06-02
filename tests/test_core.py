import tempfile
import unittest
from pathlib import Path

from src.zerossl_ip_renewer import extract_challenge, write_atomic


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


if __name__ == "__main__":
    unittest.main()

"""Cross-language vector pin — same contract as the Rust, TS, Go, and Dart
suites: reproduce api-spec/examples/crypto_vectors.json exactly."""
import json
import pathlib
import unittest

from identrax import ed25519_verify, nin_hash, sha256_hex, verify_webhook_signature

VECTORS = json.loads(
    (pathlib.Path(__file__).parent / "../../../api-spec/examples/crypto_vectors.json")
    .resolve()
    .read_text()
)


class TestVectors(unittest.TestCase):
    def test_sha256(self):
        for entry in VECTORS["sha256"]:
            self.assertEqual(sha256_hex(entry["input_utf8"].encode()), entry["hash_hex"])
            if "last4" in entry:
                self.assertEqual(nin_hash(entry["input_utf8"]), entry["hash_hex"])

    def test_ed25519(self):
        ed = VECTORS["ed25519"]
        self.assertTrue(
            ed25519_verify(ed["public_key_b64url"], ed["message_utf8"], ed["signature_b64url"])
        )
        self.assertFalse(
            ed25519_verify(ed["public_key_b64url"], ed["message_utf8"] + "x", ed["signature_b64url"])
        )

    def test_webhook_hmac(self):
        wh = VECTORS["webhook_hmac"]
        self.assertTrue(
            verify_webhook_signature(
                wh["secret_utf8"], wh["header"], wh["body_utf8"], now_unix=wh["timestamp"] + 10
            )
        )
        self.assertFalse(
            verify_webhook_signature(
                wh["secret_utf8"], wh["header"], "{}", now_unix=wh["timestamp"] + 10
            )
        )
        self.assertFalse(
            verify_webhook_signature(
                wh["secret_utf8"], wh["header"], wh["body_utf8"], now_unix=wh["timestamp"] + 3600
            )
        )


if __name__ == "__main__":
    unittest.main()

import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stdout

from hashkit.cli import main
from hashkit.core import HashKitError, digest_bytes, digest_file, verify_manifest


class TestHashKit(unittest.TestCase):
    def test_known_vectors(self) -> None:
        self.assertEqual(
            digest_bytes(b"hello world", "sha256"),
            "b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9",
        )
        self.assertEqual(digest_bytes(b"123456789", "crc32"), "cbf43926")
        with self.assertRaises(HashKitError):
            digest_bytes(b"abc", "bogus")

    def test_file_hash_and_manifest_verify(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p1 = os.path.join(tmp, "a.txt")
            p2 = os.path.join(tmp, "b.txt")
            with open(p1, "wb") as fh:
                fh.write(b"alpha")
            with open(p2, "wb") as fh:
                fh.write(b"beta")

            d1 = digest_file(p1, ["sha256", "crc32"])
            self.assertEqual(d1["sha256"], digest_bytes(b"alpha", "sha256"))

            manifest = [
                f"{d1['sha256']}  a.txt",
                f"{'0' * 64}  b.txt",
                f"{'f' * 64}  missing.txt",
            ]
            res = verify_manifest(manifest, base_dir=tmp)
            self.assertEqual([r.status for r in res], ["OK", "MISMATCH", "MISSING"])

    def test_cli_text_and_same(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = main(["--json", "text", "hello world", "-a", "sha256"])
        self.assertEqual(code, 0)
        self.assertTrue(json.loads(buf.getvalue())["sha256"].startswith("b94d27b9"))

        with tempfile.TemporaryDirectory() as tmp:
            a = os.path.join(tmp, "x.bin")
            b = os.path.join(tmp, "y.bin")
            with open(a, "wb") as fa, open(b, "wb") as fb:
                fa.write(b"same")
                fb.write(b"same")
            buf = io.StringIO()
            with redirect_stdout(buf):
                self.assertEqual(main(["same", a, b]), 0)


if __name__ == "__main__":
    unittest.main()

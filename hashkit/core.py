"""Core streaming hashing, digest comparison and manifest verification."""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import os
import re
import zlib
from typing import Dict, List, Optional, Sequence, Tuple

SUPPORTED_ALGORITHMS: Tuple[str, ...] = (
    "crc32",
    "md5",
    "sha1",
    "sha256",
    "sha512",
    "sha3_256",
    "blake2s",
    "blake2b",
)

_HEX_LEN_TO_ALGO: Dict[int, str] = {
    8: "crc32",
    32: "md5",
    40: "sha1",
    64: "sha256",
    128: "sha512",
}

_MANIFEST_RE = re.compile(r"^(?P<digest>[0-9a-fA-F]+)\s+\*?(?P<path>.+)$")
_CHUNK_SIZE = 1024 * 1024


class HashKitError(ValueError):
    """Raised on unsupported algorithms or malformed checksum manifests."""


@dataclass(frozen=True)
class VerifyResult:
    path: str
    algorithm: str
    expected: str
    actual: Optional[str]
    status: str  # "OK" | "MISMATCH" | "MISSING"

    def to_dict(self) -> dict:
        return {
            "path": self.path,
            "algorithm": self.algorithm,
            "expected": self.expected,
            "actual": self.actual,
            "status": self.status,
        }


def normalize_algorithm(name: str) -> str:
    key = name.strip().lower().replace("-", "_")
    aliases = {"sha256sum": "sha256", "sha1sum": "sha1", "sha512sum": "sha512", "sha3": "sha3_256"}
    key = aliases.get(key, key)
    if key not in SUPPORTED_ALGORITHMS:
        raise HashKitError(
            f"Unsupported algorithm '{name}' (choose from {', '.join(SUPPORTED_ALGORITHMS)})"
        )
    return key


def digest_bytes(data: bytes, algorithm: str = "sha256") -> str:
    algo = normalize_algorithm(algorithm)
    if algo == "crc32":
        return f"{zlib.crc32(data) & 0xFFFFFFFF:08x}"
    h = hashlib.new(algo)
    h.update(data)
    return h.hexdigest()


def digest_file(path: str, algorithms: Sequence[str] = ("sha256",)) -> Dict[str, str]:
    """Stream-hash a file once across one or more algorithms."""
    algos = [normalize_algorithm(a) for a in algorithms]
    hashers = {a: hashlib.new(a) for a in algos if a != "crc32"}
    want_crc = "crc32" in algos
    crc_val = 0

    try:
        with open(path, "rb") as fh:
            while True:
                chunk = fh.read(_CHUNK_SIZE)
                if not chunk:
                    break
                if want_crc:
                    crc_val = zlib.crc32(chunk, crc_val)
                for h in hashers.values():
                    h.update(chunk)
    except OSError as exc:
        raise HashKitError(f"Cannot read '{path}': {exc}") from exc

    out: Dict[str, str] = {}
    for a in algos:
        if a == "crc32":
            out[a] = f"{crc_val & 0xFFFFFFFF:08x}"
        else:
            out[a] = hashers[a].hexdigest()
    return out


def verify_manifest(
    manifest_lines: Sequence[str],
    *,
    base_dir: str = ".",
    algorithm: Optional[str] = None,
) -> List[VerifyResult]:
    """Verify GNU-style '<digest>  <path>' manifest lines."""
    forced_algo = normalize_algorithm(algorithm) if algorithm else None
    results: List[VerifyResult] = []
    for lineno, raw in enumerate(manifest_lines, start=1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        m = _MANIFEST_RE.match(line)
        if not m:
            raise HashKitError(f"Malformed manifest line {lineno}: '{line}'")
        expected = m.group("digest").lower()
        rel_path = m.group("path").strip()
        algo = forced_algo or _HEX_LEN_TO_ALGO.get(len(expected))
        if not algo:
            raise HashKitError(
                f"Cannot infer algorithm from {len(expected)}-char digest on line {lineno} (pass -a)"
            )
        full_path = rel_path if os.path.isabs(rel_path) else os.path.join(base_dir, rel_path)
        if not os.path.isfile(full_path):
            results.append(VerifyResult(rel_path, algo, expected, None, "MISSING"))
            continue
        actual = digest_file(full_path, [algo])[algo]
        status = "OK" if actual == expected else "MISMATCH"
        results.append(VerifyResult(rel_path, algo, expected, actual, status))
    return results

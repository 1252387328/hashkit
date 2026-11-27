"""Zero-dependency checksum calculator and manifest verifier."""

from .core import (
    SUPPORTED_ALGORITHMS,
    HashKitError,
    VerifyResult,
    digest_bytes,
    digest_file,
    verify_manifest,
)

__all__ = [
    "SUPPORTED_ALGORITHMS",
    "HashKitError",
    "VerifyResult",
    "digest_bytes",
    "digest_file",
    "verify_manifest",
]
__version__ = "0.1.0"

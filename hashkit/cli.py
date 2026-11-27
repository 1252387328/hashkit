"""Command-line interface for hashkit."""

from __future__ import annotations

import argparse
import json
import os
import sys
from typing import List, Optional

from . import __version__
from .core import (
    SUPPORTED_ALGORITHMS,
    HashKitError,
    digest_bytes,
    digest_file,
    normalize_algorithm,
    verify_manifest,
)


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="hashkit",
        description="Compute, compare and verify file/text checksums and manifests.",
    )
    parser.add_argument("--version", action="version", version=f"hashkit {__version__}")
    parser.add_argument("--json", action="store_true", help="Output JSON")

    sub = parser.add_subparsers(dest="command", required=True)

    p_sum = sub.add_parser("sum", help="Compute checksums for one or more files")
    p_sum.add_argument("files", nargs="+", help="File paths to hash")
    p_sum.add_argument("-a", "--algo", default="sha256", help="Hash algorithm (default: sha256)")
    p_sum.add_argument("--all", action="store_true", help="Compute all supported algorithms")

    p_txt = sub.add_parser("text", help="Compute checksum of a UTF-8 string")
    p_txt.add_argument("string", help="Text string to hash")
    p_txt.add_argument("-a", "--algo", default="sha256", help="Hash algorithm (default: sha256)")
    p_txt.add_argument("--all", action="store_true", help="Compute all supported algorithms")

    p_ver = sub.add_parser("verify", help="Verify a SHA256SUMS-style checksum manifest")
    p_ver.add_argument("manifest", help="Path to checksum manifest file")
    p_ver.add_argument("-a", "--algo", default=None, help="Explicit algorithm (auto-detected by digest length)")

    p_same = sub.add_parser("same", help="Check whether two files have identical content")
    p_same.add_argument("file_a", help="First file")
    p_same.add_argument("file_b", help="Second file")
    p_same.add_argument("-a", "--algo", default="sha256", help="Hash algorithm (default: sha256)")

    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    try:
        if args.command == "sum":
            algos = list(SUPPORTED_ALGORITHMS) if args.all else [normalize_algorithm(args.algo)]
            records = []
            for path in args.files:
                digests = digest_file(path, algos)
                records.append({"path": path, "digests": digests})
            if args.json:
                print(json.dumps(records, indent=2))
            else:
                for rec in records:
                    if len(algos) == 1:
                        a = algos[0]
                        print(f"{rec['digests'][a]}  {rec['path']}")
                    else:
                        print(rec["path"])
                        for a in algos:
                            print(f"  {a:10s} {rec['digests'][a]}")
            return 0

        if args.command == "text":
            algos = list(SUPPORTED_ALGORITHMS) if args.all else [normalize_algorithm(args.algo)]
            raw = args.string.encode("utf-8")
            digests = {a: digest_bytes(raw, a) for a in algos}
            if args.json:
                print(json.dumps(digests, indent=2))
            elif len(algos) == 1:
                print(digests[algos[0]])
            else:
                for a in algos:
                    print(f"{a:10s} {digests[a]}")
            return 0

        if args.command == "verify":
            try:
                with open(args.manifest, "r", encoding="utf-8") as fh:
                    lines = fh.readlines()
            except OSError as exc:
                raise HashKitError(f"Cannot read '{args.manifest}': {exc}") from exc
            base_dir = os.path.dirname(os.path.abspath(args.manifest)) or "."
            results = verify_manifest(lines, base_dir=base_dir, algorithm=args.algo)
            all_ok = all(r.status == "OK" for r in results) and bool(results)
            if args.json:
                print(json.dumps({"ok": all_ok, "results": [r.to_dict() for r in results]}, indent=2))
            else:
                for r in results:
                    print(f"{r.status:8s}  {r.path} ({r.algorithm})")
            return 0 if all_ok else 1

        if args.command == "same":
            algo = normalize_algorithm(args.algo)
            da = digest_file(args.file_a, [algo])[algo]
            db = digest_file(args.file_b, [algo])[algo]
            equal = da == db
            if args.json:
                print(json.dumps({"equal": equal, "algorithm": algo, "a": da, "b": db}, indent=2))
            else:
                print("IDENTICAL" if equal else "DIFFERENT")
                print(f"  {da}  {args.file_a}")
                print(f"  {db}  {args.file_b}")
            return 0 if equal else 1

    except HashKitError as exc:
        if args.json:
            print(json.dumps({"error": str(exc)}), file=sys.stderr)
        else:
            print(f"error: {exc}", file=sys.stderr)
        return 2

    return 0


if __name__ == "__main__":
    raise SystemExit(main())

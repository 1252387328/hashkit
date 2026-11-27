# hashkit

Compute, compare and verify file or text checksums (`md5`, `sha1`, `sha256`, `sha512`, `sha3_256`, `blake2b`, `blake2s`, `crc32`) and GNU-style `SHA256SUMS` manifests. Zero dependencies.

## Install

```bash
pip install .
```

Or run without installing:

```bash
python3 -m hashkit --help
```

## Usage

### Hash files (GNU `sha256sum` compatible output)

```bash
hashkit sum README.md pyproject.toml
hashkit sum -a blake2b archive.tar.gz
hashkit sum --all README.md
```

### Hash a text string

```bash
hashkit text "hello world"
hashkit text "hello world" --all --json
```

### Verify a checksum manifest

```bash
hashkit sum *.whl > SHA256SUMS
hashkit verify SHA256SUMS
```

### Compare two files by digest

```bash
hashkit same file_a.bin file_b.bin
```

## Run tests

```bash
python3 -m unittest discover -s tests
```

## License

MIT

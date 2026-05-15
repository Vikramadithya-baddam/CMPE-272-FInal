#!/usr/bin/env python3
"""
common/hash_file.py
Stream-hash a file and print its SHA-256.  Used to verify transfer integrity
from the command line without loading the full file into memory.

Usage:
    python common/hash_file.py <file> [<file2> ...]
    python common/hash_file.py test_4gb.bin received_a.bin received_b.bin

Exit codes:
    0  – all files hashed successfully (no comparison performed)
    1  – a file was not found or could not be read

To compare two files' hashes, pipe through diff or compare the printed output.
"""

import hashlib
import pathlib
import sys
import time

CHUNK_SIZE = 4 * 1024 * 1024   # 4 MiB read buffer


def sha256_file(path: pathlib.Path) -> str:
    h = hashlib.sha256()
    size = path.stat().st_size
    done = 0
    t0   = time.monotonic()
    with path.open("rb") as f:
        while True:
            blk = f.read(CHUNK_SIZE)
            if not blk:
                break
            h.update(blk)
            done += len(blk)
            pct = done / size * 100 if size else 100
            print(f"\r  hashing … {pct:5.1f}%", end="", flush=True)
    elapsed = time.monotonic() - t0
    mbps    = size / (1024**2) / elapsed if elapsed > 0 else 0
    print(f"\r  {' ' * 30}\r", end="")  # clear progress line
    return h.hexdigest()


def main() -> None:
    if len(sys.argv) < 2:
        print(f"Usage: python {sys.argv[0]} <file> [<file2> ...]")
        sys.exit(1)

    results = {}
    ok = True
    for arg in sys.argv[1:]:
        p = pathlib.Path(arg)
        if not p.is_file():
            print(f"[ERROR] Not found: {p}", file=sys.stderr)
            ok = False
            continue
        digest = sha256_file(p)
        results[str(p)] = digest
        size_gib = p.stat().st_size / (1024**3)
        print(f"SHA-256  {digest}  {p}  ({size_gib:.3f} GiB)")

    # If exactly two files given, compare automatically
    if len(results) == 2:
        vals = list(results.values())
        if vals[0] == vals[1]:
            print("\n[MATCH]  Hashes are identical – transfer integrity confirmed.")
        else:
            print("\n[MISMATCH]  Hashes DIFFER – files are not identical!", file=sys.stderr)
            ok = False

    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
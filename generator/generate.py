"""Writes every vector to ../testdata/{file,key}/. Run from any directory: python3 generator/generate.py"""

import shutil
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))

import files  # noqa: E402
import ext_aead  # noqa: E402
import keys  # noqa: E402

BASE = Path(__file__).resolve().parent.parent

SETS = (
    ("testdata/file", files.VECTORS),
    ("testdata/key", keys.VECTORS),
    # Not format version 1: a separate set, so version 1 stays untouched.
    ("extensions/aead-draft-pr736/file", ext_aead.VECTORS),
)

for sub, vectors in SETS:
    out = BASE / sub
    shutil.rmtree(out, ignore_errors=True)
    out.mkdir(parents=True)
    for build in vectors:
        build().write(out)
    print(f"{len(vectors)} vectors in {sub}/")

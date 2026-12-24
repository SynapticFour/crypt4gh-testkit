"""Writes every vector to ../testdata/{file,key}/. Run from any directory: python3 generator/generate.py"""

import shutil
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))

import files  # noqa: E402
import keys  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent / "testdata"

for sub, vectors in (("file", files.VECTORS), ("key", keys.VECTORS)):
    out = ROOT / sub
    shutil.rmtree(out, ignore_errors=True)
    out.mkdir(parents=True)
    for build in vectors:
        build().write(out)
    print(f"{len(vectors)} vectors in testdata/{sub}/")

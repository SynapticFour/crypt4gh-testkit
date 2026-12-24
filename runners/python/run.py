"""Runs the testkit against the Python reference implementation (pip install crypt4gh).

Usage: python3 runners/python/run.py testdata > results/python.jsonl
"""

import hashlib
import io
import json
import logging
import sys
import tempfile
import zlib
from pathlib import Path

import crypt4gh
from crypt4gh import keys as c4gh_keys
from crypt4gh.lib import decrypt, encrypt

logging.disable(logging.CRITICAL)


def parse(path: Path):
    raw = path.read_bytes()
    head, body = raw.split(b"\n\n", 1)
    meta = {}
    for line in head.decode().splitlines():
        k, v = line.split(": ", 1)
        meta.setdefault(k, []).append(v)
    if meta.get("compressed") == ["zlib"]:
        body = zlib.decompress(body)
    return meta, body


def one(meta, key):
    return meta[key][0] if key in meta else None


def run_file(meta, body):
    keys = [(0, bytes.fromhex(sk), None) for sk in meta.get("secret key", [])]
    start = int(one(meta, "range start") or 0)
    span = one(meta, "range span")
    out = io.BytesIO()
    try:
        decrypt(keys, io.BytesIO(body), out, offset=start, span=int(span) if span else None)
        error = None
    except BaseException as e:  # the reference calls sys.exit in places
        error = f"{type(e).__name__}: {e}"
    released = out.getvalue()
    digest = hashlib.sha256(released).hexdigest()
    if one(meta, "expect") == "success":
        if error:
            return "fail", f"error: {error}"
        if digest != one(meta, "payload"):
            return "fail", f"wrong plaintext ({len(released)} bytes)"
        return "pass", ""
    if error is None:
        return "fail", f"accepted ({len(released)} bytes released)"
    if released and digest != one(meta, "payload"):
        return "fail", f"released {len(released)} bytes that do not match the payload hash; {error}"
    return "pass", error


def run_key(meta, body):
    kind = one(meta, "kind")
    with tempfile.NamedTemporaryFile(suffix=".key") as f:
        f.write(body)
        f.flush()
        try:
            if kind.endswith("private key"):
                got = c4gh_keys.get_private_key(f.name, lambda: one(meta, "passphrase") or "")
                want = one(meta, "secret key")
            else:
                got = c4gh_keys.get_public_key(f.name)
                want = one(meta, "public key")
                if one(meta, "expect") != "success":
                    # A bad public key may also be refused when it is used.
                    encrypt([(0, bytes(32), bytes(got))], io.BytesIO(b"x"), io.BytesIO())
            error = None
        except BaseException as e:
            error = f"{type(e).__name__}: {e}"
    if one(meta, "expect") == "success":
        if error:
            return "fail", f"error: {error}"
        if bytes(got).hex() != want:
            return "fail", "wrong key"
        return "pass", ""
    if error is None:
        return "fail", "accepted"
    return "pass", error


def main():
    root = Path(sys.argv[1])
    print(json.dumps({"implementation": f"crypt4gh (Python) {crypt4gh.__version__}"}))
    for sub, fn in (("file", run_file), ("key", run_key)):
        if not (root / sub).is_dir():
            continue
        for path in sorted((root / sub).iterdir()):
            meta, body = parse(path)
            result, detail = fn(meta, body)
            print(json.dumps({"vector": f"{sub}/{path.name}", "expect": one(meta, "expect"), "result": result, "detail": detail[:300]}))


main()

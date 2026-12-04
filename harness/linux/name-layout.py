#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR GPL-2.0-only
"""Exercise the three APFS directory key modes on a disposable mounted volume."""
import errno
import os
from pathlib import Path
import sys


def expected(mode):
    # The prefix exercises resuming in a run of equal unhashed cookie prefixes.
    files = {f"entry-{i:04d}": b"" for i in range(600)}
    files["Café"] = b"composed"
    files["Alias"] = b"composed"
    if mode == "raw":
        files["Cafe\u0301"] = b"decomposed"
    if mode != "folding":
        files["CAFÉ"] = b"upper"
    return files


def exercise(root, mode):
    root.mkdir()
    (root / "Café").write_bytes(b"composed")
    # Refusing a destination must preserve earlier edits in the same batch.
    bad = os.fsencode(root) + b"/bad-\xff"
    source = root / "Café"
    for create in (lambda: open(bad, "xb").close(), lambda: os.mkdir(bad),
                   lambda: os.symlink("target", bad), lambda: os.link(source, bad),
                   lambda: os.rename(source, bad)):
        try:
            create()
        except OSError as exc:
            if exc.errno != errno.EILSEQ:
                raise
        else:
            raise AssertionError("accepted a malformed UTF-8 destination")
        assert source.read_bytes() == b"composed"
        assert source.stat().st_nlink == 1
    for name, distinct, data in [
        ("Cafe\u0301", mode == "raw", b"decomposed"),
        ("CAFÉ", mode != "folding", b"upper"),
    ]:
        path = root / name
        if distinct:
            with path.open("xb") as f:
                f.write(data)
            os.rename(path, root / "temporary-name")
            assert (root / "Café").read_bytes() == b"composed"
            os.rename(root / "temporary-name", path)
        else:
            try:
                path.open("xb").close()
            except FileExistsError:
                pass
            else:
                raise AssertionError(f"exclusive create accepted equivalent {name!r}")
            assert os.path.samefile(path, root / "Café")
    os.link(root / "Café", root / "Alias")
    if mode == "raw":
        (root / "Café").unlink()
        assert not (root / "Café").exists()
        assert (root / "Cafe\u0301").read_bytes() == b"decomposed"
        assert (root / "Alias").stat().st_nlink == 1
        os.link(root / "Alias", root / "Café")
    for name in expected(mode):
        if name.startswith("entry-"):
            (root / name).touch(exist_ok=False)


def verify(root, mode):
    files = expected(mode)
    entries = os.listdir(root)
    assert sorted(entries) == sorted(files), (len(entries), len(files))
    for name, data in files.items():
        assert (root / name).read_bytes() == data, name
    assert os.path.samefile(root / "Alias", root / "Café")
    assert (root / "Café").stat().st_nlink == 2
    assert os.path.samefile(root / "Café", root / "Cafe\u0301") == (mode != "raw")
    assert os.path.samefile(root / "Café", root / "CAFÉ") == (mode == "folding")


if __name__ == "__main__":
    operation, mode, mount = sys.argv[1:]
    assert mode in {"raw", "sensitive", "folding"}
    root = Path(mount) / "name-layout"
    if operation == "write":
        exercise(root, mode)
    elif operation != "verify":
        raise SystemExit(f"unknown operation {operation!r}")
    verify(root, mode)

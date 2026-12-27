#!/usr/bin/env python3
"""Fail if a WASM file contains one of the given local folders.

Usage: check-wasm-paths.py --forbid DIR [--forbid DIR ...] WASM_FILE [WASM_FILE ...]

Exit 0: no file contains a forbidden folder.
Exit 1: at least one does. Exit 2: usage error, unreadable file, or not a WASM file.
"""
import argparse
import os
import sys

HEADER = b"\0asm\x01\0\0\0"


def needles(dirs):
    """Return [(folder, bytes to search for), ...]; ValueError for an empty or relative folder.

    The folder `/` cannot be searched for and is left out.
    """
    found = {}
    for d in dirs:
        if not os.path.isabs(d):
            raise ValueError("folder must be an absolute path: %r" % d)
        stripped = d.rstrip("/")
        if not stripped:
            continue
        for folder in (stripped, os.path.realpath(stripped).rstrip("/")):
            if not folder:
                continue
            needle = os.fsencode(folder)
            # A single-part folder such as /root is also an ordinary word in
            # strings, so it only counts when a `/` follows.
            if len([part for part in folder.split("/") if part]) == 1:
                needle += b"/"
            found[folder] = needle
    return list(found.items())


def find_paths(data, dirs):
    """Return [(folder, number of occurrences), ...] for each folder found in data."""
    hits = []
    for folder, needle in needles(dirs):
        count = data.count(needle)
        if count:
            hits.append((folder, count))
    return hits


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--forbid", action="append", default=[], metavar="DIR")
    ap.add_argument("files", nargs="*", metavar="WASM_FILE")
    try:
        args = ap.parse_args(argv)
    except SystemExit as e:
        return 2 if e.code else 0
    if not args.forbid:
        print("error: no --forbid folders given", file=sys.stderr)
        return 2
    if not args.files:
        print("error: no WASM files given", file=sys.stderr)
        return 2
    try:
        searched = needles(args.forbid)
    except ValueError as e:
        print("error: %s" % e, file=sys.stderr)
        return 2
    for d in args.forbid:
        if not d.rstrip("/"):
            print("note: the folder %s cannot be searched for; skipped" % d, file=sys.stderr)
    if not searched:
        print("error: no folder left to search for", file=sys.stderr)
        return 2

    status = 0
    for path in args.files:
        try:
            with open(path, "rb") as f:
                data = f.read()
        except OSError as e:
            print("error: %s: %s" % (path, e), file=sys.stderr)
            status = 2
            continue
        if not data.startswith(HEADER):
            print("error: %s: not a WASM file" % path, file=sys.stderr)
            status = 2
            continue
        for folder, needle in searched:
            count = data.count(needle)
            if not count:
                continue
            message = "%s: contains local folder %s (%d occurrence(s))" % (path, folder, count)
            if needle.endswith(b"/"):
                message += (
                    "; the match may be an ordinary relative path, a deeper folder avoids it"
                )
            print(message, file=sys.stderr)
            status = status or 1
    return status


if __name__ == "__main__":
    sys.exit(main())

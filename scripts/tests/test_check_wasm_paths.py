"""Unit and command-line tests of scripts/check-wasm-paths.py.

All folder names are made up.
"""

import importlib.util
import os
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT = os.path.join(HERE, "..", "check-wasm-paths.py")
_spec = importlib.util.spec_from_file_location("check_wasm_paths", SCRIPT)
checker = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(checker)

HEADER = b"\0asm\x01\0\0\0"
ALICE = "/home/alice"
INSIDE = b"/home/alice/.cargo/registry/src/x/lib.rs"


def leb(n):
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def custom(payload, name=b"note"):
    body = leb(len(name)) + name + payload
    return b"\x00" + leb(len(body)) + body


class FunctionTest(unittest.TestCase):
    def test_needles_are_pairs_of_folder_and_bytes(self):
        self.assertEqual(checker.needles([ALICE]), [(ALICE, b"/home/alice")])

    def test_needles_reject_empty_and_relative(self):
        for bad in ("", "home/alice", "./x", "."):
            with self.subTest(folder=bad), self.assertRaises(ValueError):
                checker.needles([bad])

    def test_duplicates_are_searched_once(self):
        self.assertEqual(
            checker.find_paths(INSIDE, [ALICE, ALICE + "/", ALICE, ALICE + "//"]),
            [(ALICE, 1)],
        )

    def test_occurrences_are_counted(self):
        self.assertEqual(checker.find_paths(INSIDE * 3, [ALICE]), [(ALICE, 3)])

    def test_nothing_found(self):
        self.assertEqual(checker.find_paths(HEADER + b"/home/bob/x", [ALICE]), [])

    def test_one_part_folder_needs_a_following_slash(self):
        self.assertEqual(checker.find_paths(b"a/root/b /rooted /root", ["/root"]), [("/root", 1)])


class CliTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = os.path.realpath(self.tmp.name)

    def write(self, fname, data):
        path = os.path.join(self.dir, fname)
        with open(path, "wb") as f:
            f.write(data)
        return path

    def run_cli(self, *args):
        return subprocess.run(
            [sys.executable, "-I", SCRIPT, *args],
            capture_output=True,
            text=True,
            timeout=60,
        )

    def assert_hit(self, data, folder=ALICE):
        path = self.write("hit.wasm", data)
        r = self.run_cli("--forbid", folder, path)
        self.assertEqual(r.returncode, 1, r.stderr)
        self.assertIn(path, r.stderr)
        self.assertIn(folder.rstrip("/"), r.stderr)
        return r

    def assert_clean(self, data, folder=ALICE):
        r = self.run_cli("--forbid", folder, self.write("ok.wasm", data))
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_clean_file(self):  # criterion 1
        self.assert_clean(HEADER)
        self.assert_clean(HEADER + custom(b"/rustc/abc/library/core/src/x.rs"))

    def test_folder_in_file(self):  # criterion 2
        self.assert_hit(HEADER + INSIDE)

    def test_no_boundary_needed(self):  # criterion 3
        cases = {
            "letters before": HEADER + b"lib.rs" + INSIDE,
            "end of the string": HEADER + b"abc/home/alice",
            "letters after": HEADER + b"/home/alicesrc",
            "custom section": HEADER + custom(INSIDE),
            "custom section name": HEADER + custom(b"", name=INSIDE),
        }
        for label, data in cases.items():
            with self.subTest(label):
                self.assert_hit(data)

    def test_folder_with_spaces(self):  # criterion 3
        folder = "/home/al ice/my stuff"
        self.assert_hit(HEADER + custom(folder.encode() + b"/x.rs"), folder)

    def test_all_hits_reported(self):  # criterion 4
        a = self.write("first.wasm", HEADER + b"/home/alice/a /opt/work/b /opt/work/c")
        clean = self.write("clean.wasm", HEADER)
        b = self.write("second.wasm", HEADER + b"/opt/work/d")
        r = self.run_cli("--forbid", ALICE, "--forbid", "/opt/work", a, clean, b)
        self.assertEqual(r.returncode, 1, r.stderr)
        self.assertNotIn("clean.wasm", r.stderr)
        lines = r.stderr.splitlines()
        self.assertEqual(len(lines), 3, r.stderr)
        for path, folder, count in ((a, ALICE, 1), (a, "/opt/work", 2), (b, "/opt/work", 1)):
            found = [l for l in lines if path in l and folder in l]
            self.assertEqual(len(found), 1, r.stderr)
            rest = found[0].replace(path, "").replace(folder, "")
            self.assertRegex(rest, rf"\b{count}\b")

    def test_trailing_slash(self):  # criterion 5
        for data in (HEADER + INSIDE, HEADER + b"/home/alice"):
            self.assert_hit(data, ALICE + "/")
        self.assert_clean(HEADER + b"/home/bob/", ALICE + "/")

    def test_symlinked_folder_finds_physical_path(self):  # criterion 6
        real = os.path.join(self.dir, "real-folder")
        link = os.path.join(self.dir, "link")
        os.mkdir(real)
        os.symlink(real, link)
        for content in (real, link):
            with self.subTest(content=content):
                p = self.write("s.wasm", HEADER + content.encode() + b"/x.rs")
                r = self.run_cli("--forbid", link, p)
                self.assertEqual(r.returncode, 1, r.stderr)
                self.assertIn(content, r.stderr)

    def test_one_part_folder(self):  # criterion 7
        r = self.assert_hit(HEADER + b"/root/.cargo/x", "/root")
        self.assertIn("relative", r.stderr)
        self.assert_clean(HEADER + b"aegis/v2/root\x00", "/root")
        self.assert_clean(HEADER + b"aegis/v2/root", "/root")
        self.assert_hit(HEADER + b"common/src/rng.rs", "/src")

    def test_deeper_folder_has_no_relative_path_note(self):
        r = self.assert_hit(HEADER + INSIDE)
        self.assertNotIn("relative", r.stderr)

    def test_root_folder_is_skipped_with_a_note(self):  # criterion 8
        clean = self.write("ok.wasm", HEADER + b"/usr/lib/x")
        r = self.run_cli("--forbid", "/", "--forbid", ALICE, clean)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertTrue(r.stderr.strip(), "no note")
        bad = self.write("bad.wasm", HEADER + INSIDE)
        r = self.run_cli("--forbid", "/", "--forbid", ALICE, bad)
        self.assertEqual(r.returncode, 1, r.stderr)

    def test_unusable_folders_exit_2(self):  # criterion 8
        p = self.write("ok.wasm", HEADER)
        for folders in (["/"], [""], ["home/alice"], [".", ALICE], [ALICE, ""]):
            with self.subTest(folders=folders):
                args = [a for d in folders for a in ("--forbid", d)]
                r = self.run_cli(*args, p)
                self.assertEqual(r.returncode, 2, r.stderr)
                self.assertNotIn("Traceback", r.stderr)

    def test_usage_and_input_errors_exit_2(self):  # criterion 9
        ok = self.write("ok.wasm", HEADER)
        cases = {
            "nothing": [],
            "no file": ["--forbid", ALICE],
            "no forbid": [ok],
            "forbid without value": [ok, "--forbid"],
            "missing": ["--forbid", ALICE, os.path.join(self.dir, "nope.wasm")],
            "a folder": ["--forbid", ALICE, self.dir],
            "empty": ["--forbid", ALICE, self.write("e.wasm", b"")],
            "short": ["--forbid", ALICE, self.write("s.wasm", HEADER[:7])],
            "bad magic": ["--forbid", ALICE, self.write("m.wasm", b"\0bad\x01\0\0\0")],
            "bad version": ["--forbid", ALICE, self.write("v.wasm", b"\0asm\x02\0\0\0")],
        }
        for label, args in cases.items():
            with self.subTest(label):
                r = self.run_cli(*args)
                self.assertEqual(r.returncode, 2, r.stderr)
                self.assertNotIn("Traceback", r.stderr)
                self.assertTrue(r.stderr.strip())

    def test_unreadable_file_does_not_stop_the_other_checks(self):
        bad = self.write("bad.wasm", HEADER + INSIDE)
        missing = os.path.join(self.dir, "nope.wasm")
        for files in ((missing, bad), (bad, missing)):
            with self.subTest(files=files):
                r = self.run_cli("--forbid", ALICE, *files)
                self.assertEqual(r.returncode, 2, r.stderr)
                self.assertIn(bad, r.stderr)

    def test_main_returns_the_status(self):
        self.assertEqual(checker.main(["--forbid", ALICE, self.write("ok.wasm", HEADER)]), 0)


if __name__ == "__main__":
    unittest.main()

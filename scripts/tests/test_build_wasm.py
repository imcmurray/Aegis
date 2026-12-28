"""Runs scripts/build-wasm.sh in a temporary folder with stand-in tools.

No compiler and no network are used. The stand-in `cargo` records each call and
writes a small WASM file for a build.
"""

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
HEADER = b"\0asm\x01\0\0\0"
COMMIT = "0123456789abcdef0123456789abcdef01234567"
REMAP = "--remap-path-prefix="

COPIED = (
    "scripts/build-wasm.sh",
    "scripts/check-wasm-imports.py",
    "scripts/check-wasm-paths.py",
    "contracts/vault-sync/pinned/aegis_vault_sync.wasm",
    "contracts/link-drop/pinned/aegis_link_drop.wasm",
    "delegates/vault-delegate/history.json",
    "contracts/vault-sync/history.json",
)

PACKAGES = {
    "aegis-vault-sync": ("freenet-main-contract", "custom"),
    "aegis-link-drop": ("freenet-main-contract", "custom"),
    "aegis-vault-delegate": ("freenet-main-delegate", "custom"),
    "aegis-browser-wasm": (None, "wasm_js"),
}
BUILT = tuple(name.replace("-", "_") for name in PACKAGES)

FAKE_CARGO = r"""
import json, os, sys
args = sys.argv[1:]
with open(os.environ["FAKE_LOG"], "a") as log:
    log.write(json.dumps({
        "args": args,
        "cwd": os.getcwd(),
        "cargo_home": os.environ.get("CARGO_HOME"),
        "encoded": os.environ.get("CARGO_ENCODED_RUSTFLAGS"),
    }) + "\n")
if args[0] == "build":
    name = args[args.index("-p") + 1].replace("-", "_")
    out = "target/wasm32-unknown-unknown/release"
    os.makedirs(out, exist_ok=True)
    data = b"\0asm\x01\0\0\0"
    extra = os.path.join(os.environ["FAKE_CONTENT"], name)
    if os.path.exists(extra):
        with open(extra, "rb") as f:
            data += f.read()
    with open(os.path.join(out, name + ".wasm"), "wb") as f:
        f.write(data)
elif args[0] == "run":
    print(json.dumps({"path": args[-1]}))
"""

FAKE_RUSTC = r"""
import os, sys
args = sys.argv[1:]
if os.environ.get("FAKE_RUSTC_FAIL"):
    sys.exit(3)
if args == ["--print", "sysroot"]:
    print(os.environ.get("FAKE_SYSROOT", ""))
elif args == ["-vV"]:
    print("rustc 1.0.0 (stand-in)")
    print("binary: rustc")
    if os.environ.get("FAKE_COMMIT"):
        print("commit-hash: " + os.environ["FAKE_COMMIT"])
    print("host: x86_64-unknown-linux-gnu")
else:
    sys.exit(2)
"""

FAKE_BINDGEN = r"""
import os, sys
args = sys.argv[1:]
out = args[args.index("--out-dir") + 1]
os.makedirs(out, exist_ok=True)
with open(os.path.join(out, "stand-in.js"), "w") as f:
    f.write("// stand-in\n")
"""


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


def custom(payload):
    body = leb(4) + b"note" + payload
    return b"\x00" + leb(len(body)) + body


class Sandbox:
    """A throwaway repository, home folder, sysroot and stand-in tools."""

    def __init__(self, test, repo="repo", home="user/home", sysroot="tool chain/sys"):
        tmp = tempfile.TemporaryDirectory()
        test.addCleanup(tmp.cleanup)
        self.base = Path(os.path.realpath(tmp.name))
        self.repo = self.base / repo
        self.home = self.base / home
        self.sysroot = self.base / sysroot
        self.bin = self.base / "bin"
        self.content = self.base / "content"
        self.log = self.base / "cargo.log"
        for folder in (self.repo, self.home, self.sysroot, self.bin, self.content):
            folder.mkdir(parents=True, exist_ok=True)
        for rel in COPIED:
            target = self.repo / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / rel, target)
        self.tool("cargo", FAKE_CARGO)
        self.tool("rustc", FAKE_RUSTC)
        self.tool("wasm-bindgen", FAKE_BINDGEN)

    def tool(self, name, source):
        script = self.bin / f"{name}.py"
        script.write_text(source)
        wrapper = self.bin / name
        wrapper.write_text(f'#!/bin/sh\nexec "{sys.executable}" "{script}" "$@"\n')
        wrapper.chmod(0o755)

    def env(self, **extra):
        env = {
            "PATH": f"{self.bin}{os.pathsep}{os.environ['PATH']}",
            "HOME": str(self.home),
            "FAKE_LOG": str(self.log),
            "FAKE_CONTENT": str(self.content),
            "FAKE_SYSROOT": str(self.sysroot),
            "FAKE_COMMIT": COMMIT,
        }
        env.update(extra)
        return {k: v for k, v in env.items() if v is not None}

    def run(self, repo=None, **extra):
        return subprocess.run(
            ["bash", str(Path(repo or self.repo) / "scripts" / "build-wasm.sh")],
            cwd=self.base,
            env=self.env(**extra),
            capture_output=True,
            text=True,
            timeout=120,
        )

    def calls(self, command=None):
        if not self.log.exists():
            return []
        calls = [json.loads(l) for l in self.log.read_text().splitlines()]
        return [c for c in calls if command is None or c["args"][0] == command]

    def plant(self, built, text):
        (self.content / built).write_bytes(custom(os.fsencode(str(text)) + b"/x.rs"))

    def snapshot(self):
        """Contents of ui/public, or None if it does not exist."""
        public = self.repo / "ui" / "public"
        if not public.exists():
            return None
        return {
            str(p.relative_to(public)): p.read_bytes() if p.is_file() else None
            for p in sorted(public.rglob("*"))
        }


def flags_of(call):
    return (call["encoded"] or "").split("\x1f")


def remaps_of(call):
    """[(from, to), ...] in the order given; rustc splits at the last `=`."""
    return [
        tuple(f[len(REMAP):].rsplit("=", 1)) for f in flags_of(call) if f.startswith(REMAP)
    ]


def mapped(call, path):
    """The path as rustc would write it: the last matching mapping wins."""
    path = Path(path)
    for source, target in reversed(remaps_of(call)):
        if path == Path(source) or Path(source) in path.parents:
            return str(Path(target) / path.relative_to(source))
    return str(path)


def package_of(call):
    args = call["args"]
    return args[args.index("-p") + 1]


class ScriptCase(unittest.TestCase):
    def build(self, box, **extra):
        result = box.run(**extra)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        builds = box.calls("build")
        self.assertEqual(len(builds), 4)
        return builds

    def check_flags(self, box, builds, cargo_home, repo=None):
        """Criteria 10 to 13 for the four builds."""
        repo = repo or box.repo
        self.assertEqual(sorted(map(package_of, builds)), sorted(PACKAGES))
        expected = {
            str(cargo_home): "/aegis-build/cargo",
            str(repo): "/aegis-build/src",
            str(box.sysroot / "lib/rustlib/src/rust"): f"/rustc/{COMMIT}",
        }
        for call in builds:
            package = package_of(call)
            feature, backend = PACKAGES[package]
            with self.subTest(package=package):
                args = ["build", "--release", "--target", "wasm32-unknown-unknown", "-p", package]
                if feature:
                    args += ["--features", feature]
                self.assertEqual(call["args"], args)
                self.assertEqual(call["cwd"], str(repo))
                self.assertEqual(call["cargo_home"], str(cargo_home))
                flags = flags_of(call)
                cfgs = [flags[i + 1] for i, f in enumerate(flags) if f == "--cfg"]
                self.assertEqual(cfgs, [f'getrandom_backend="{backend}"'])
                self.assertEqual(sum("getrandom_backend" in f for f in flags), 1)
                self.assertNotIn("--remap-path-prefix", flags)
                remaps = dict(remaps_of(call))
                for source, target in expected.items():
                    self.assertEqual(remaps.get(source), target, remaps)
                self.assertEqual(len(flags), 2 + len(remaps_of(call)), flags)


class BuildFlagsTest(ScriptCase):
    def test_four_builds_with_backend_and_mappings(self):  # criteria 10-13
        box = Sandbox(self)
        self.check_flags(box, self.build(box), box.home / ".cargo")
        self.assertTrue((box.home / ".cargo").is_dir())

    def test_cargo_home_set(self):  # criterion 13
        box = Sandbox(self)
        cargo_home = box.base / "elsewhere/cargo"  # does not exist yet
        self.check_flags(box, self.build(box, CARGO_HOME=str(cargo_home)), cargo_home)
        self.assertTrue(cargo_home.is_dir())

    def test_cargo_home_empty(self):  # criterion 13
        box = Sandbox(self)
        self.check_flags(box, self.build(box, CARGO_HOME=""), box.home / ".cargo")

    def test_cargo_home_relative(self):
        box = Sandbox(self)
        self.check_flags(box, self.build(box, CARGO_HOME="local cargo"), box.repo / "local cargo")

    def test_cargo_home_trailing_slash(self):
        box = Sandbox(self)
        cargo_home = box.base / "c/home"
        self.check_flags(box, self.build(box, CARGO_HOME=f"{cargo_home}/"), cargo_home)

    def test_spaces_and_equals_everywhere(self):  # criterion 14
        box = Sandbox(self, repo="my repo = 1", home="the user/home dir", sysroot="a b/sys root")
        cargo_home = box.base / "cargo home=x"
        self.check_flags(box, self.build(box, CARGO_HOME=str(cargo_home)), cargo_home)

    def test_spaces_with_default_cargo_home(self):  # criterion 14
        box = Sandbox(self, repo="my repo", home="the user/home dir")
        self.check_flags(box, self.build(box), box.home / ".cargo")

    def test_cargo_home_inside_the_repository(self):  # criterion 15
        box = Sandbox(self)
        cargo_home = box.repo / ".cargo-home"
        builds = self.build(box, CARGO_HOME=str(cargo_home))
        self.check_flags(box, builds, cargo_home)
        for call in builds:
            sources = [s for s, _ in remaps_of(call)]
            self.assertGreater(sources.index(str(cargo_home)), sources.index(str(box.repo)))
            self.assertEqual(mapped(call, cargo_home / "r/x.rs"), "/aegis-build/cargo/r/x.rs")
            self.assertEqual(mapped(call, box.repo / "c/x.rs"), "/aegis-build/src/c/x.rs")

    def test_repository_inside_the_cargo_home(self):
        box = Sandbox(self, repo="outer/repo")
        builds = self.build(box, CARGO_HOME=str(box.base / "outer"))
        for call in builds:
            self.assertEqual(mapped(call, box.repo / "x.rs"), "/aegis-build/src/x.rs")

    def test_sysroot_inside_the_cargo_home(self):  # criterion 15
        box = Sandbox(self, sysroot="cargo home/toolchains/t")
        cargo_home = box.base / "cargo home"
        builds = self.build(box, CARGO_HOME=str(cargo_home))
        self.check_flags(box, builds, cargo_home)
        src = box.sysroot / "lib/rustlib/src/rust"
        for call in builds:
            sources = [s for s, _ in remaps_of(call)]
            self.assertGreater(sources.index(str(src)), sources.index(str(cargo_home)))
            self.assertEqual(
                mapped(call, src / "library/x.rs"), f"/rustc/{COMMIT}/library/x.rs"
            )

    def test_symlinked_rust_source_maps_both_spellings(self):
        box = Sandbox(self)
        real = box.base / "distro sources/rust"
        real.mkdir(parents=True)
        src = box.sysroot / "lib/rustlib/src/rust"
        src.parent.mkdir(parents=True)
        src.symlink_to(real)
        for call in self.build(box):
            remaps = dict(remaps_of(call))
            self.assertEqual(remaps.get(str(src)), f"/rustc/{COMMIT}")
            self.assertEqual(remaps.get(str(real)), f"/rustc/{COMMIT}")

    def test_rustc_variable_is_used(self):
        box = Sandbox(self)
        box.tool("my-rustc", FAKE_RUSTC)
        box.tool("rustc", "import sys\nsys.exit(9)\n")
        self.build(box, RUSTC=str(box.bin / "my-rustc"))

    def test_caller_flags_do_not_reach_the_wasm_builds(self):  # criterion 16
        box = Sandbox(self)
        theirs = "--cfg\x1fcaller_encoded"
        builds = self.build(box, RUSTFLAGS="--cfg caller_plain", CARGO_ENCODED_RUSTFLAGS=theirs)
        for call in builds:
            self.assertNotIn("caller_", call["encoded"])
        runs = box.calls("run")
        self.assertEqual(len(runs), 3)
        for call in runs:
            self.assertEqual(call["encoded"], theirs)

    def test_host_commands_get_no_flags(self):  # criterion 16
        box = Sandbox(self)
        self.build(box)
        runs = box.calls("run")
        self.assertEqual(len(runs), 3)
        for call in runs:
            self.assertIsNone(call["encoded"])


class PathCheckTest(ScriptCase):
    def assert_stopped(self, box, result, folder, before):
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn(str(folder), result.stderr)
        self.assertEqual(box.snapshot(), before)
        self.assertEqual(box.calls("run"), [])

    def seed_public(self, box):
        public = box.repo / "ui/public"
        public.mkdir(parents=True)
        for name in ("aegis_vault_delegate.wasm", "aegis_vault_sync.hash.json"):
            (public / name).write_bytes(b"old " + name.encode())

    def test_folder_left_in_a_built_file(self):  # criterion 17
        for built in BUILT:
            for which in ("cargo_home", "repo", "home"):
                for seeded in (False, True):
                    with self.subTest(built=built, folder=which, seeded=seeded):
                        box = Sandbox(self)
                        cargo_home = box.base / "separate/cargo"
                        folder = {"cargo_home": cargo_home, "repo": box.repo, "home": box.home}[which]
                        if seeded:
                            self.seed_public(box)
                        before = box.snapshot()
                        box.plant(built, folder)
                        result = box.run(CARGO_HOME=str(cargo_home))
                        self.assert_stopped(box, result, folder, before)
                        self.assertIn(f"{built}.wasm", result.stderr)
                        self.assertEqual(len(box.calls("build")), 4)

    def test_repository_reached_through_a_symlink(self):
        for spelling in ("link", "physical"):
            with self.subTest(spelling=spelling):
                box = Sandbox(self)
                link = box.base / "link to repo"
                link.symlink_to(box.repo)
                folder = link if spelling == "link" else box.repo
                box.plant("aegis_browser_wasm", folder)
                result = box.run(repo=link)
                self.assert_stopped(box, result, folder, None)
                for call in box.calls("build"):
                    self.assertEqual(dict(remaps_of(call)).get(str(box.repo)), "/aegis-build/src")

    def test_home_and_cargo_home_through_symlinks(self):
        for name in ("HOME", "CARGO_HOME"):
            for spelling in ("link", "physical"):
                with self.subTest(variable=name, spelling=spelling):
                    box = Sandbox(self)
                    real = box.base / "real/dir"
                    real.mkdir(parents=True)
                    link = box.base / "linked"
                    link.symlink_to(real)
                    folder = link if spelling == "link" else real
                    box.plant("aegis_link_drop", folder)
                    result = box.run(**{name: str(link)})
                    self.assert_stopped(box, result, folder, None)
                    if name == "CARGO_HOME":
                        for call in box.calls("build"):
                            self.assertEqual(call["cargo_home"], str(real))
                            self.assertEqual(
                                dict(remaps_of(call)).get(str(real)), "/aegis-build/cargo"
                            )

    def test_import_check_still_runs_before_the_browser_build(self):
        box = Sandbox(self)
        # An import section with one function import from `env`.
        body = b"\x01\x03env\x01f\x00\x00"
        (box.content / "aegis_link_drop").write_bytes(b"\x02" + leb(len(body)) + body)
        result = box.run()
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(len(box.calls("build")), 3)
        self.assertIsNone(box.snapshot())


class StagingTest(ScriptCase):
    def test_clean_build_is_staged(self):  # criterion 18
        box = Sandbox(self)
        (box.content / "aegis_vault_delegate").write_bytes(custom(b"fresh delegate"))
        self.build(box)
        public = box.repo / "ui/public"
        self.assertEqual(
            (public / "aegis_vault_delegate.wasm").read_bytes(),
            HEADER + custom(b"fresh delegate"),
        )
        for name, directory in (("aegis_vault_sync", "vault-sync"), ("aegis_link_drop", "link-drop")):
            pinned = box.repo / "contracts" / directory / "pinned" / f"{name}.wasm"
            self.assertEqual((public / f"{name}.wasm").read_bytes(), pinned.read_bytes())
        for name in ("aegis_vault_delegate", "aegis_vault_sync", "aegis_link_drop"):
            meta = json.loads((public / f"{name}.hash.json").read_text())
            self.assertEqual(meta["path"], f"ui/public/{name}.wasm")
        self.assertEqual(
            (public / "aegis_vault_delegate.history.json").read_bytes(),
            (box.repo / "delegates/vault-delegate/history.json").read_bytes(),
        )
        self.assertEqual(
            (public / "aegis_vault_sync.history.json").read_bytes(),
            (box.repo / "contracts/vault-sync/history.json").read_bytes(),
        )
        self.assertTrue((public / "browser-wasm/stand-in.js").is_file())


class EarlyFailureTest(ScriptCase):
    def test_stops_before_any_build(self):  # criterion 19
        cases = {
            "HOME unset": {"HOME": None},
            "HOME empty": {"HOME": ""},
            "no commit hash": {"FAKE_COMMIT": None},
            "empty sysroot": {"FAKE_SYSROOT": ""},
            "rustc fails": {"FAKE_RUSTC_FAIL": "1"},
        }
        for label, extra in cases.items():
            with self.subTest(label):
                box = Sandbox(self)
                result = box.run(**extra)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("error", result.stderr)
                self.assertEqual(box.calls(), [])
                self.assertIsNone(box.snapshot())


class ChangelogTest(unittest.TestCase):
    def test_one_unreleased_heading_first(self):  # criterion 21
        lines = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8").splitlines()
        heads = [l for l in lines if l.startswith("## ")]
        self.assertEqual(heads[0], "## [Unreleased]")
        self.assertEqual(heads.count("## [Unreleased]"), 1)


if __name__ == "__main__":
    unittest.main()

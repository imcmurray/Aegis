"""Offline checks on the lockfiles, workflows, shipped contracts and notes."""

import json
import os
import re
import subprocess
import tempfile
import tomllib
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
WORKFLOWS = ROOT / ".github" / "workflows"

PINNED_USES = re.compile(r"^[\w.-]+/[\w./-]+@[0-9a-f]{40}\s+#\s*\S.*$")


def read(rel):
    return (ROOT / rel).read_text(encoding="utf-8")


# --- helpers -----------------------------------------------------------------


def version_tuple(text):
    match = re.match(r"^v?(\d+)\.(\d+)\.(\d+)", text)
    if not match:
        raise ValueError(f"not a version: {text!r}")
    return tuple(int(part) for part in match.groups())


def indent_of(line):
    return len(line) - len(line.lstrip(" "))


def is_content(line):
    stripped = line.strip()
    return bool(stripped) and not stripped.startswith("#")


def block(text, key, indent):
    """Lines nested under `key:` found at exactly `indent`, or None."""
    lines = text.splitlines()
    head = re.compile(rf"^ {{{indent}}}{re.escape(key)}:\s*(#.*)?$")
    for start, line in enumerate(lines):
        if head.match(line):
            body = []
            for child in lines[start + 1 :]:
                if is_content(child) and indent_of(child) <= indent:
                    break
                body.append(child)
            return "\n".join(body)
    return None


def mapping(body, indent):
    """`key: value` pairs at exactly `indent`, inline comments removed."""
    pairs = {}
    for line in (body or "").splitlines():
        if is_content(line) and indent_of(line) == indent:
            key, sep, value = line.strip().partition(":")
            if sep:
                pairs[key] = re.sub(r"(^|\s)#.*$", "", value).strip()
    return pairs


def job(text, name):
    jobs = block(text, "jobs", 0)
    return None if jobs is None else block(jobs, name, 2)


def job_names(text):
    return list(mapping(block(text, "jobs", 0), 2))


def needs(body):
    value = mapping(body, 4).get("needs")
    if value is None:
        return set()
    if value:
        return {v.strip() for v in value.strip("[]").split(",") if v.strip()}
    return {
        line.strip()[2:].strip()
        for line in (block(body, "needs", 4) or "").splitlines()
        if line.strip().startswith("- ")
    }


def uses_values(text):
    return [
        match.group(1).strip()
        for match in re.finditer(r"^[ \t]*(?:-[ \t]+)?uses:(.*)$", text, re.M)
    ]


def run_blocks(text):
    lines = text.splitlines()
    scripts = []
    for index, line in enumerate(lines):
        match = re.match(r"^(\s*(?:-\s+)?)run:\s*(.*)$", line)
        if not match:
            continue
        column, value = len(match.group(1)), match.group(2).strip()
        if value and value[0] not in "|>":
            scripts.append(value)
            continue
        body = []
        for child in lines[index + 1 :]:
            if child.strip() and indent_of(child) <= column:
                break
            body.append(child)
        width = min((indent_of(c) for c in body if c.strip()), default=0)
        scripts.append("\n".join(c[width:] for c in body).strip() + "\n")
    return scripts


def steps(job_body):
    """Each step of a job as its own text, with the leading dash blanked."""
    body = block(job_body, "steps", 4)
    if body is None:
        return []
    found = []
    for line in body.splitlines():
        if line.startswith("      - "):
            found.append(["        " + line[8:]])
        elif found:
            found[-1].append(line)
    return ["\n".join(step) for step in found]


class HelperTest(unittest.TestCase):
    SAMPLE = """\
on:
  push:
  workflow_call:
permissions:
  contents: read # note
jobs:
  a:
    uses: ./.github/workflows/ci.yml
  b:
    needs: [a, c]
    permissions:
      pages: write
    steps:
      - name: one
        uses: o/r@v1
      - name: two
        env:
          X: ${{ y }}
        run: |
          echo "$X"

          echo done
      - run: echo ${{ z }}
  c:
    needs:
      - a
"""

    def test_block_and_mapping(self):
        self.assertEqual(
            list(mapping(block(self.SAMPLE, "on", 0), 2)), ["push", "workflow_call"]
        )
        self.assertEqual(
            mapping(block(self.SAMPLE, "permissions", 0), 2), {"contents": "read"}
        )
        self.assertIsNone(block(self.SAMPLE, "missing", 0))

    def test_jobs_and_needs(self):
        self.assertEqual(job_names(self.SAMPLE), ["a", "b", "c"])
        self.assertEqual(needs(job(self.SAMPLE, "b")), {"a", "c"})
        self.assertEqual(needs(job(self.SAMPLE, "c")), {"a"})
        self.assertEqual(needs(job(self.SAMPLE, "a")), set())

    def test_uses_run_and_steps(self):
        self.assertEqual(
            uses_values(self.SAMPLE), ["./.github/workflows/ci.yml", "o/r@v1"]
        )
        self.assertEqual(
            run_blocks(self.SAMPLE),
            ['echo "$X"\n\necho done\n', "echo ${{ z }}"],
        )
        self.assertEqual(len(steps(job(self.SAMPLE, "b"))), 3)

    def test_versions_compare_numerically(self):
        self.assertLess(version_tuple("6.4.6"), version_tuple("6.4.10"))
        self.assertLess(version_tuple("8.9.0"), version_tuple("8.23.0"))

    def test_pin_pattern(self):
        sha = "0" * 40
        self.assertRegex(f"o/r@{sha} # v1.2.3", PINNED_USES)
        for bad in ("o/r@v4", f"o/r@{sha}", f"o/r@{sha} #", f"o/r@{sha[1:]} # v1"):
            self.assertNotRegex(bad, PINNED_USES)


# --- lockfiles ---------------------------------------------------------------


def cargo_versions(rel):
    with open(ROOT / rel, "rb") as handle:
        packages = tomllib.load(handle)["package"]
    found = {}
    for package in packages:
        found.setdefault(package["name"], set()).add(package["version"])
    return found


class CargoLockTest(unittest.TestCase):
    FILES = ("Cargo.lock", "fuzz/Cargo.lock")

    def test_serde_json_floor(self):
        versions = cargo_versions("Cargo.lock").get("serde_json", set())
        self.assertTrue(versions, "serde_json not found")
        for version in versions:
            self.assertGreaterEqual(version_tuple(version), (1, 0, 157))
            self.assertLess(version_tuple(version), (2, 0, 0))

    def test_fuzz_lock_has_no_serde_json(self):
        self.assertNotIn("serde_json", cargo_versions("fuzz/Cargo.lock"))

    def test_replaced_releases_are_absent(self):
        replaced = {
            "serde": "1.0.229",
            "serde_core": "1.0.229",
            "serde_derive": "1.0.229",
            "pin-project-lite": "0.2.17",
        }
        for rel in self.FILES:
            found = cargo_versions(rel)
            for name, version in replaced.items():
                with self.subTest(lock=rel, crate=name):
                    self.assertNotIn(version, found.get(name, set()))

    def test_serde_crates_share_one_version(self):
        for rel in self.FILES:
            found = cargo_versions(rel)
            with self.subTest(lock=rel):
                self.assertIn("serde", found)
                self.assertEqual(len(found["serde"]), 1, found["serde"])
                for name in ("serde_core", "serde_derive"):
                    if name in found:
                        self.assertEqual(found[name], found["serde"], name)

    def test_frozen_versions(self):
        both = {
            "ml-dsa": "0.1.1",
            "ml-kem": "0.3.2",
            "argon2": "0.5.3",
            "chacha20poly1305": "0.10.1",
            "hkdf": "0.12.4",
            "sha2": "0.10.9",
        }
        root_only = {
            "curve25519-dalek": "4.1.3",
            "freenet-stdlib": "0.12.1",
            "chrono": "0.4.45",
            "wasm-bindgen": "0.2.126",
        }
        root = cargo_versions("Cargo.lock")
        for name, version in {**both, **root_only}.items():
            with self.subTest(lock="Cargo.lock", crate=name):
                self.assertIn(version, root.get(name, set()))
        fuzz = cargo_versions("fuzz/Cargo.lock")
        for name, version in both.items():
            if name in fuzz:
                with self.subTest(lock="fuzz/Cargo.lock", crate=name):
                    self.assertIn(version, fuzz[name])


class NpmLockTest(unittest.TestCase):
    def test_every_copy_meets_its_floor(self):
        floors = {
            "vite": ((6, 4, 6), 7),
            "ws": ((8, 23, 0), 9),
            "nanoid": ((3, 3, 18), 4),
            "source-map-js": ((1, 2, 2), 2),
        }
        packages = json.loads(read("ui/package-lock.json"))["packages"]
        for name, (floor, next_major) in floors.items():
            copies = {
                path: meta["version"]
                for path, meta in packages.items()
                if path == f"node_modules/{name}"
                or path.endswith(f"/node_modules/{name}")
            }
            self.assertTrue(copies, f"{name} not found")
            for path, version in copies.items():
                with self.subTest(path=path, version=version):
                    self.assertGreaterEqual(version_tuple(version), floor)
                    self.assertLess(version_tuple(version)[0], next_major)


# --- workflows ---------------------------------------------------------------


def all_workflows():
    files = sorted([*WORKFLOWS.glob("*.yml"), *WORKFLOWS.glob("*.yaml")])
    return {path.name: path.read_text(encoding="utf-8") for path in files}


class ActionPinTest(unittest.TestCase):
    def test_every_external_action_is_pinned(self):
        workflows = all_workflows()
        self.assertLessEqual({"ci.yml", "pages.yml", "cli-release.yml"}, set(workflows))
        for name, text in workflows.items():
            values = uses_values(text)
            self.assertTrue(values, f"no uses: found in {name}")
            for value in values:
                if value.startswith("./"):
                    continue
                with self.subTest(workflow=name, uses=value):
                    self.assertRegex(value, PINNED_USES)

    def test_major_versions_and_consistent_pins(self):
        majors = {
            "actions/checkout": 4,
            "actions/setup-node": 4,
            "actions/upload-pages-artifact": 3,
            "actions/deploy-pages": 4,
            "Swatinem/rust-cache": 2,
            "rustsec/audit-check": 2,
            "EmbarkStudios/cargo-deny-action": 2,
        }
        shas = {}
        for name, text in all_workflows().items():
            for value in uses_values(text):
                if value.startswith("./"):
                    continue
                action, _, rest = value.partition("@")
                sha, _, comment = rest.partition("#")
                shas.setdefault(action, set()).add(sha.strip())
                with self.subTest(workflow=name, uses=value):
                    if action in majors:
                        self.assertRegex(
                            comment.strip(), rf"^v{majors[action]}(\.\d+){{0,2}}\b"
                        )
                    elif action == "dtolnay/rust-toolchain":
                        self.assertRegex(
                            comment.strip(), r"^master \d{4}-\d{2}-\d{2}\b"
                        )
        for action, found in shas.items():
            with self.subTest(action=action):
                self.assertEqual(len(found), 1, found)


class CiWorkflowTest(unittest.TestCase):
    def test_triggers(self):
        on = mapping(block(read(".github/workflows/ci.yml"), "on", 0), 2)
        self.assertLessEqual({"push", "pull_request", "workflow_call"}, set(on))

    def test_gate_jobs_exist(self):
        names = job_names(read(".github/workflows/ci.yml"))
        self.assertLessEqual({"test", "rust-audit", "cargo-deny"}, set(names))

    def test_gate_failures_are_not_ignored(self):
        text = read(".github/workflows/ci.yml")
        self.assertTrue(job_names(text))
        self.assertNotRegex(text, r"(?m)^[ \t]*(?:-[ \t]+)?continue-on-error:")


class PagesWorkflowTest(unittest.TestCase):
    def setUp(self):
        self.text = read(".github/workflows/pages.yml")

    def permissions(self, name):
        return mapping(block(job(self.text, name), "permissions", 4), 6)

    def ci_caller(self):
        callers = [
            name
            for name in job_names(self.text)
            if mapping(job(self.text, name), 4).get("uses")
            == "./.github/workflows/ci.yml"
        ]
        self.assertEqual(len(callers), 1, callers)
        return callers[0]

    def test_top_level_and_build_are_read_only(self):
        self.assertEqual(
            mapping(block(self.text, "permissions", 0), 2), {"contents": "read"}
        )
        self.assertEqual(self.permissions("build"), {"contents": "read"})

    def test_deploy_permissions_only_on_deploy(self):
        self.assertEqual(
            self.permissions("deploy"), {"pages": "write", "id-token": "write"}
        )
        deploy = job(self.text, "deploy")
        rest = self.text.replace(deploy, "")
        self.assertNotEqual(rest, self.text)
        self.assertNotRegex(rest, r"(?m)^[^#\n]*\b(pages|id-token):\s*write")
        self.assertNotRegex(self.text, r"(?m)^\s*permissions:\s*write-all")

    def test_deploy_waits_for_ci_and_build(self):
        caller = self.ci_caller()
        deploy = job(self.text, "deploy")
        self.assertLessEqual({caller, "build"}, needs(deploy))
        self.assertNotIn("if", mapping(deploy, 4))
        self.assertNotIn("continue-on-error", job(self.text, caller))

    def test_ci_caller_grants(self):
        self.assertEqual(
            self.permissions(self.ci_caller()),
            {"contents": "read", "checks": "write", "issues": "write"},
        )

    def test_toolchain_matches_rust_toolchain_file(self):
        with open(ROOT / "rust-toolchain.toml", "rb") as handle:
            channel = tomllib.load(handle)["toolchain"]["channel"]
        setup = [
            step
            for step in steps(job(self.text, "build"))
            if "dtolnay/rust-toolchain@" in step
        ]
        self.assertEqual(len(setup), 1)
        inputs = mapping(block(setup[0], "with", 8), 10)
        self.assertEqual(inputs.get("toolchain", "").strip("\"'"), channel)
        self.assertEqual(inputs.get("targets"), "wasm32-unknown-unknown")


class CliReleaseWorkflowTest(unittest.TestCase):
    def setUp(self):
        self.text = read(".github/workflows/cli-release.yml")

    def upload_step(self):
        found = [
            step
            for name in job_names(self.text)
            for step in steps(job(self.text, name))
            if "gh release upload" in step
        ]
        self.assertEqual(len(found), 1)
        return found[0]

    def test_no_cargo_cache(self):
        values = uses_values(self.text)
        self.assertTrue(values)
        for value in values:
            self.assertNotIn("rust-cache", value)
            self.assertNotIn("actions/cache", value)

    def test_run_blocks_have_no_expressions(self):
        scripts = run_blocks(self.text)
        self.assertTrue(scripts)
        for script in scripts:
            with self.subTest(script=script[:60]):
                self.assertNotIn("${{", script)

    def test_upload_env(self):
        env = mapping(block(self.upload_step(), "env", 8), 10)
        self.assertEqual(env.get("EVENT_NAME"), "${{ github.event_name }}")
        self.assertEqual(
            env.get("RELEASE_EVENT_TAG"), "${{ github.event.release.tag_name }}"
        )
        self.assertEqual(env.get("INPUT_RELEASE_TAG"), "${{ inputs.release_tag }}")
        self.assertEqual(env.get("GH_TOKEN"), "${{ secrets.GITHUB_TOKEN }}")

    def test_upload_is_still_conditional_on_a_tag(self):
        condition = mapping(self.upload_step(), 8).get("if", "")
        self.assertIn("release", condition)
        self.assertIn("inputs.release_tag", condition)

    def test_upload_script_picks_the_tag_for_each_event(self):
        """Runs the step's script with a stand-in `gh` that records its args."""
        scripts = run_blocks(self.upload_step())
        self.assertEqual(len(scripts), 1)
        # The second tag holds shell syntax: it must arrive as plain text.
        cases = (
            ("release", "v1.2.3", "", "v1.2.3"),
            ("workflow_dispatch", "", "v4.5.6 $(echo x)", "v4.5.6 $(echo x)"),
        )
        for event, release_tag, input_tag, expected in cases:
            with self.subTest(event=event), tempfile.TemporaryDirectory() as tmp:
                log = Path(tmp) / "args"
                gh = Path(tmp) / "gh"
                gh.write_text('#!/bin/sh\nprintf \'%s\\n\' "$@" > "$GH_LOG"\n')
                gh.chmod(0o755)
                env = {
                    "PATH": f"{tmp}{os.pathsep}{os.environ['PATH']}",
                    "GH_LOG": str(log),
                    "GH_TOKEN": "unused",
                    "EVENT_NAME": event,
                    "RELEASE_EVENT_TAG": release_tag,
                    "INPUT_RELEASE_TAG": input_tag,
                }
                result = subprocess.run(
                    ["bash", "-c", scripts[0]],
                    cwd=tmp,
                    env=env,
                    capture_output=True,
                    text=True,
                    timeout=60,
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                args = log.read_text().splitlines()
                self.assertEqual(args[:3], ["release", "upload", expected])


# --- shipped files, versions, notes ------------------------------------------


class ShippedContractTest(unittest.TestCase):
    CONTRACTS = {
        "aegis_vault_sync": (
            "vault-sync",
            "7cFetG8bR6BLUcXxKDnuAVLkrTMvAWwLV7duz7vzRth",
        ),
        "aegis_link_drop": (
            "link-drop",
            "7NMwr14MSTivJ4e968vCXed5BZA2iKpqnXheaMoy36d1",
        ),
    }

    def test_pinned_and_staged_match_and_hashes_hold(self):
        for name, (directory, code_hash) in self.CONTRACTS.items():
            with self.subTest(contract=name):
                pinned = ROOT / "contracts" / directory / "pinned" / f"{name}.wasm"
                staged = ROOT / "ui" / "public" / f"{name}.wasm"
                self.assertEqual(pinned.read_bytes(), staged.read_bytes())
                meta = json.loads(read(f"ui/public/{name}.hash.json"))
                self.assertEqual(meta["code_hash_b58"], code_hash)
                self.assertEqual(meta["size"], staged.stat().st_size)


class VersionAndNotesTest(unittest.TestCase):
    def test_manifest_versions_agree(self):
        with open(ROOT / "Cargo.toml", "rb") as handle:
            cargo = tomllib.load(handle)["workspace"]["package"]["version"]
        ui = json.loads(read("ui/package.json"))["version"]
        self.assertEqual(cargo, ui)

    def test_decisions_note_is_current(self):
        flat = " ".join(read("docs/CRYPTO-V2-DECISIONS.md").split())
        self.assertNotIn("`nanoid` GHSA is Vite-dev-only", flat)


if __name__ == "__main__":
    unittest.main()

"""Keep engine builds locked and archive comparisons isolated by protocol."""

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
WORKFLOWS = ROOT / ".github/workflows"
STEP = re.compile(r"(?ms)^      - .*?(?=^      - |\Z)")


def checkout_errors(source: str) -> list[str]:
    return [
        step
        for step in STEP.findall(source)
        if "uses: actions/checkout@" in step
        and not re.search(r"(?m)^          persist-credentials: false$", step)
    ]


class WorkflowCachingAndProtocolsTests(unittest.TestCase):
    def test_every_checkout_disables_persisted_credentials(self):
        count = 0
        for path in WORKFLOWS.glob("*.yml"):
            source = path.read_text(encoding="utf-8")
            count += source.count("uses: actions/checkout@")
            self.assertFalse(checkout_errors(source), path.name)
        self.assertGreater(count, 0)

    def test_checkout_check_rejects_missing_or_enabled_setting(self):
        base = "      - uses: actions/checkout@" + "a" * 40 + "\n"
        for setting in ("", "        with:\n          persist-credentials: true\n"):
            with self.subTest(setting=setting):
                self.assertTrue(checkout_errors(base + setting))
        self.assertFalse(
            checkout_errors(base + "        with:\n          persist-credentials: false\n")
        )

    def test_cargo_caches_are_bound_to_checked_out_engine_and_locked_inputs(self):
        for filename, commit in (
            ("pack-engine-compat.yml", "env.ENGINE_COMMIT"),
            ("engine-drift.yml", "steps.context.outputs.commit"),
        ):
            with self.subTest(filename=filename):
                source = (WORKFLOWS / filename).read_text(encoding="utf-8")
                caches = [s for s in STEP.findall(source) if "uses: actions/cache@" in s]
                self.assertEqual(len(caches), 1)
                cache = caches[0]
                self.assertRegex(cache, r"actions/cache@[0-9a-f]{40}")
                self.assertIn(commit, cache)
                for value in (
                    "runner.os",
                    "runner.arch",
                    "engine/Cargo.lock",
                    "engine/rust-toolchain.toml",
                    "~/.cargo/registry/index",
                    "~/.cargo/registry/cache",
                    "~/.cargo/git/db",
                    "engine/target",
                ):
                    self.assertIn(value, cache)
                self.assertNotIn("restore-keys:", cache)
                self.assertLess(source.index("path: engine"), source.index(cache))
                self.assertLess(
                    source.index(cache),
                    source.index(
                        "\n          cargo build"
                        if filename.startswith("pack")
                        else "run: cargo build"
                    ),
                )
                self.assertIn("cargo build --release --locked", source)
                self.assertNotIn("continue-on-error: true", source)
        pinned = (WORKFLOWS / "pack-engine-compat.yml").read_text(encoding="utf-8")
        commit = re.search(r"ENGINE_COMMIT: ([0-9a-f]{40})", pinned)[1]
        self.assertIn("ref: " + commit, pinned)
        self.assertIn('[ "$actual_commit" != "$ENGINE_COMMIT" ]', pinned)

    def test_drift_defaults_and_dispatch_select_the_same_pack_protocol(self):
        source = (WORKFLOWS / "engine-drift.yml").read_text(encoding="utf-8")
        self.assertIn('default: "28"', source)
        self.assertIn('options: ["28", "30"]', source)
        self.assertIn("PROTOCOL: ${{ inputs.protocol || '28' }}", source)
        self.assertIn('case "$PROTOCOL" in', source)
        self.assertIn("28|30) ;;", source)
        self.assertIn("exit 1", source)
        self.assertIn('pack="$GITHUB_WORKSPACE/protocol-$PROTOCOL"', source)
        self.assertIn("protocol = %s\\n", source)
        self.assertIn('"$PROTOCOL" > "$work/.stellar-canary.toml"', source)
        self.assertIn('"$engine" fixtures --fixtures-dir "$pack" --protocol "$PROTOCOL"', source)
        self.assertIn(
            '"$engine" check --fixtures-dir "$pack" --protocol "$PROTOCOL" --json --no-cache',
            source,
        )
        self.assertNotIn("--protocol 28", source)
        for step in STEP.findall(source):
            if "run:" in step:
                self.assertNotIn(
                    "${{ inputs.",
                    step,
                    "dispatch inputs must reach shell only through environment",
                )
        self.assertIn("schedule:", source)
        self.assertNotIn("  pull_request:", source)
        self.assertNotIn("  push:", source)

    def test_archive_comparison_keeps_protocol_results_separate(self):
        source = (WORKFLOWS / "archive-baseline.yml").read_text(encoding="utf-8")
        for pack in ("protocol-28", "protocol-29", "protocol-30"):
            self.assertEqual(source.count(f'      - "{pack}/**"'), 2)
        self.assertEqual(source.count('pack: ["protocol-28", "protocol-29", "protocol-30"]'), 2)
        self.assertIn('--pack "${{ matrix.pack }}"', source)
        self.assertIn(
            "name: digests-${{ matrix.pack }}-${{ matrix.os }}-py${{ matrix.python-version }}",
            source,
        )
        self.assertIn("pattern: digests-${{ matrix.pack }}-*", source)
        self.assertIn('--cell "${{ matrix.os }}-py${{ matrix.python-version }}"', source)
        self.assertIn('--expected-matrix "$ARCHIVE_MATRIX"', source)
        self.assertIn("if: always()", source)
        self.assertNotIn("continue-on-error: true", source)

    def test_live_evidence_keeps_failure_diagnostics_like_protocol30(self):
        source = (WORKFLOWS / "live-evidence.yml").read_text(encoding="utf-8")
        for needle in (
            "LIVE_DIR: protocol-28/evidence/live",
            "--timeout 30",
            'rm -rf "$LIVE_DIR"',
            'mkdir -p "$LIVE_DIR/run"',
            "continue-on-error: true",
            '> "$LIVE_DIR/run/capture.log" 2>&1',
            'printf \'%s\\n\' "$status" > "$LIVE_DIR/run/exit-code.txt"',
            "if-no-files-found: warn",
        ):
            with self.subTest(needle=needle):
                self.assertIn(needle, source)
        self.assertRegex(
            source,
            r"(?ms)- name: Upload the captures and the records\n        if: always\(\)",
        )
        self.assertIn("Require executed, passing checks", source)

    def test_validate_workflow_installs_pinned_tools_with_hashed_requirements(self):
        source = (WORKFLOWS / "validate.yml").read_text(encoding="utf-8")
        pip_lines = [line for line in source.splitlines() if "pip install" in line]
        self.assertTrue(pip_lines)
        for line in pip_lines:
            with self.subTest(line=line.strip()):
                self.assertIn("--require-hashes", line)
        for filename, package, version in (
            ("requirements-ruff.txt", "ruff", "0.17.2"),
            ("requirements-coverage.txt", "coverage", "7.16.2"),
        ):
            with self.subTest(requirement=filename):
                self.assertIn(f"-r {filename}", source)
                text = (ROOT / filename).read_text(encoding="utf-8")
                requirements = [
                    line.rstrip(" \\")
                    for line in text.splitlines()
                    if line and not line.startswith("#") and not line.startswith(" ")
                ]
                self.assertEqual(requirements, [f"{package}=={version}"])
                self.assertIn("--hash=sha256:", text)

    def test_protocol28_live_workflow_is_manual_only(self):
        workflow = (WORKFLOWS / "live-evidence.yml").read_text(encoding="utf-8")
        self.assertIn("  workflow_dispatch:\n", workflow)
        self.assertNotIn("schedule:", workflow)

    def test_protocol29_live_workflow_and_docs_are_manual_only(self):
        workflow = (WORKFLOWS / "protocol29-live-evidence.yml").read_text(encoding="utf-8")
        self.assertIn("  workflow_dispatch:\n", workflow)
        self.assertNotIn("schedule:", workflow)
        docs = (ROOT / "docs" / "protocol-29-live-verification.md").read_text(encoding="utf-8")
        self.assertIn("workflow_dispatch", docs)
        self.assertNotIn("07:42", docs)
        self.assertNotIn("weekly", docs.lower())


if __name__ == "__main__":
    unittest.main()

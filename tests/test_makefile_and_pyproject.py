"""Regression tests for Makefile targets and root pyproject.toml (#759-#762)."""

import configparser
import re
import tomllib
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]


def _parse_makefile_targets(text: str) -> dict[str, list[str]]:
    """Parse top-level Make target recipes into {target: [commands]}."""
    targets: dict[str, list[str]] = {}
    current: str | None = None
    for line in text.splitlines():
        if not line or line.lstrip().startswith("#"):
            continue
        if line.startswith("\t"):
            if current is not None:
                targets[current].append(line[1:])
            continue
        match = re.match(r"^([A-Za-z0-9_.-]+)\s*:\s*(.*)$", line)
        if match and not line.startswith("."):
            current = match.group(1)
            targets.setdefault(current, [])
        else:
            current = None
    return targets


class MakefileAndPyprojectTests(unittest.TestCase):
    """Verify Makefile additions and root Python configuration metadata."""

    def test_makefile_declares_phony_and_new_targets(self) -> None:
        makefile = (REPO_ROOT / "Makefile").read_text(encoding="utf-8")
        phony_match = re.search(r"^\.PHONY:\s*(.+)$", makefile, flags=re.MULTILINE)
        self.assertIsNotNone(phony_match)
        phony_targets = set(phony_match.group(1).split())
        expected = {
            "lint",
            "format-check",
            "records-all",
            "ml-dsa-verify",
            "ml-dsa-test",
            "check",
        }
        self.assertTrue(expected.issubset(phony_targets))

        targets = _parse_makefile_targets(makefile)
        self.assertEqual(targets.get("lint"), ["ruff check ."])
        self.assertEqual(targets.get("format-check"), ["ruff format --check ."])
        self.assertEqual(
            targets.get("records-all"),
            [
                "python3 tools/evidence/record_structural.py protocol-28",
                "python3 tools/evidence/record_structural.py protocol-30",
            ],
        )
        self.assertEqual(
            targets.get("ml-dsa-verify"),
            [
                "cargo run --manifest-path tools/ml-dsa-vectors/Cargo.toml"
                " --bin verify -- tests/vectors/cap-0087",
            ],
        )
        self.assertEqual(
            targets.get("ml-dsa-test"),
            [
                "cargo test --manifest-path tools/ml-dsa-vectors/Cargo.toml --bin verify",
                "python3 -m unittest tests/test_cap87_ml_dsa_vectors.py -v",
            ],
        )

    def test_makefile_check_includes_lint_and_pack_guidance_covers_p30(self) -> None:
        makefile = (REPO_ROOT / "Makefile").read_text(encoding="utf-8")
        check_line = re.search(r"^check:\s*(.+)$", makefile, flags=re.MULTILINE)
        self.assertIsNotNone(check_line)
        check_deps = check_line.group(1).split()
        self.assertIn("lint", check_deps)
        self.assertIn("validate", check_deps)
        self.assertIn("registry-check", check_deps)
        self.assertIn("test", check_deps)
        self.assertIn("protocol-30", makefile)

    def test_pyproject_matches_ruff_and_coverage_configs(self) -> None:
        pyproject_path = REPO_ROOT / "pyproject.toml"
        self.assertTrue(pyproject_path.is_file())
        pyproject = tomllib.loads(pyproject_path.read_text(encoding="utf-8"))
        ruff_cfg = tomllib.loads((REPO_ROOT / "ruff.toml").read_text(encoding="utf-8"))

        project = pyproject["project"]
        self.assertEqual(project["requires-python"], ">=3.11")
        self.assertEqual(project["dependencies"], [])

        tool_ruff = pyproject["tool"]["ruff"]
        self.assertEqual(tool_ruff["target-version"], ruff_cfg["target-version"])
        self.assertEqual(tool_ruff["line-length"], ruff_cfg["line-length"])
        self.assertEqual(tool_ruff["lint"], ruff_cfg["lint"])

        cov = configparser.ConfigParser()
        cov.read(REPO_ROOT / ".coveragerc", encoding="utf-8")
        tool_cov = pyproject["tool"]["coverage"]
        self.assertEqual(tool_cov["run"]["branch"], cov.getboolean("run", "branch"))
        self.assertEqual(tool_cov["run"]["source"], [cov.get("run", "source")])
        self.assertEqual(tool_cov["report"]["fail_under"], cov.getint("report", "fail_under"))
        self.assertEqual(
            tool_cov["report"]["show_missing"], cov.getboolean("report", "show_missing")
        )
        self.assertEqual(tool_cov["report"]["precision"], cov.getint("report", "precision"))
        self.assertEqual(
            tool_cov["report"]["include_namespace_packages"],
            cov.getboolean("report", "include_namespace_packages"),
        )
        # coverage 7.16.2 registers this option under [report]; placing it in
        # [run] emits an unrecognized-option warning.
        self.assertFalse(cov.has_option("run", "include_namespace_packages"))


if __name__ == "__main__":
    unittest.main()

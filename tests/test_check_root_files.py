"""Unit tests for tools/validate/check_root_files.py (F-054, issue #328).

All tests run completely offline and use stubbed file lists and temporary
directories to verify that root file checking behaves deterministically.
"""

from __future__ import annotations

import io
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from tools.validate.check_root_files import (
    DEFAULT_ALLOWLIST,
    check_root_entries,
    extract_root_entry,
    get_root_entries,
    is_allowed,
    main,
)


class TestCheckRootFiles(unittest.TestCase):
    """Tests for root-level file validation logic."""

    def test_extract_root_entry(self) -> None:
        """extract_root_entry returns the top-level name across path formats."""
        self.assertEqual(extract_root_entry("README.md"), "README.md")
        self.assertEqual(extract_root_entry("./README.md"), "README.md")
        self.assertEqual(extract_root_entry("tools/validate/validate.py"), "tools")
        self.assertEqual(extract_root_entry("tools/"), "tools")
        self.assertEqual(extract_root_entry(".github/workflows/validate.yml"), ".github")
        self.assertEqual(extract_root_entry("tests\\test_check_root_files.py"), "tests")
        self.assertEqual(extract_root_entry(""), "")
        self.assertEqual(extract_root_entry("///"), "")

    def test_is_allowed_for_legitimate_files(self) -> None:
        """Legitimate repository root files and directories are permitted."""
        for entry in DEFAULT_ALLOWLIST:
            self.assertTrue(is_allowed(entry), f"{entry} should be allowed")
            self.assertTrue(is_allowed(f"{entry}/"), f"{entry}/ with slash should be allowed")

    def test_is_allowed_for_protocol_packs(self) -> None:
        """Protocol pack directories matching protocol-\\d+ are permitted."""
        self.assertTrue(is_allowed("protocol-28"))
        self.assertTrue(is_allowed("protocol-29"))
        self.assertTrue(is_allowed("protocol-30"))
        self.assertTrue(is_allowed("protocol-999"))

    def test_changelog_fragment_directory_is_allowed(self) -> None:
        """Immutable release-note fragments are a documented root directory."""
        self.assertIn("changelog.d", DEFAULT_ALLOWLIST)
        self.assertEqual(check_root_entries(["changelog.d/common/example.md"]), [])

    def test_is_allowed_rejects_stray_files(self) -> None:
        """Stray files and unexpected directories are rejected."""
        self.assertFalse(is_allowed("diff.txt"))
        self.assertFalse(is_allowed("PR_DESCRIPTION.md"))
        self.assertFalse(is_allowed("main_CONTRIBUTING.md"))
        self.assertFalse(is_allowed("stray.py"))
        self.assertFalse(is_allowed("protocol-unknown-name"))

    def test_check_root_entries_success_with_stubbed_list(self) -> None:
        """Validation succeeds when all stubbed entries match the allow-list."""
        stubbed_files = [
            "README.md",
            "CONTRIBUTING.md",
            "Makefile",
            "pyproject.toml",
            ".gitignore",
            ".gitattributes",
            "tools/validate/validate.py",
            "tests/test_validate.py",
            "protocol-28/README.md",
            ".github/workflows/validate.yml",
        ]
        unexpected = check_root_entries(stubbed_files)
        self.assertEqual(unexpected, [])

    def test_pyproject_toml_is_allowlisted(self) -> None:
        """Root pyproject.toml is accepted by the default root allow-list."""
        self.assertEqual(check_root_entries(["pyproject.toml"]), [])

    def test_check_root_entries_fails_and_names_stray_file(self) -> None:
        """Validation fails and names the exact stray file when present."""
        stubbed_files = [
            "README.md",
            "CONTRIBUTING.md",
            "diff.txt",
        ]
        unexpected = check_root_entries(stubbed_files)
        self.assertEqual(unexpected, ["diff.txt"])

    def test_check_root_entries_fails_with_multiple_stray_files(self) -> None:
        """Validation names all unexpected files sorted alphabetically."""
        stubbed_files = [
            "README.md",
            "PR_DESCRIPTION.md",
            "diff.txt",
            "main_CONTRIBUTING.md",
            "arbitrary_file.json",
        ]
        unexpected = check_root_entries(stubbed_files)
        self.assertEqual(
            unexpected,
            ["PR_DESCRIPTION.md", "arbitrary_file.json", "diff.txt", "main_CONTRIBUTING.md"],
        )

    def test_check_root_entries_with_custom_allowlist(self) -> None:
        """check_root_entries respects a user-provided custom allow-list."""
        custom_allowlist = frozenset({"README.md", "src"})
        self.assertEqual(
            check_root_entries(["README.md", "src/main.py"], allowlist=custom_allowlist), []
        )
        self.assertEqual(
            check_root_entries(["README.md", "Makefile"], allowlist=custom_allowlist),
            ["Makefile"],
        )

    def test_get_root_entries_fs_fallback(self) -> None:
        """get_root_entries falls back to filesystem scanning when git is not used."""
        with tempfile.TemporaryDirectory() as temp_dir:
            temp_path = Path(temp_dir)
            (temp_path / "README.md").write_text("Hello\n", encoding="utf-8")
            (temp_path / "Makefile").write_text("all:\n", encoding="utf-8")
            (temp_path / "docs").mkdir()
            (temp_path / ".git").mkdir()

            with patch("subprocess.run", side_effect=FileNotFoundError("git not found")):
                entries = get_root_entries(temp_path)

            self.assertIn("README.md", entries)
            self.assertIn("Makefile", entries)
            self.assertIn("docs", entries)
            self.assertNotIn(".git", entries)

    def test_get_root_entries_called_process_error_fallback(self) -> None:
        """get_root_entries falls back to filesystem scanning when git command fails."""
        with tempfile.TemporaryDirectory() as temp_dir:
            temp_path = Path(temp_dir)
            (temp_path / "README.md").write_text("Hello\n", encoding="utf-8")
            (temp_path / "src").mkdir()
            (temp_path / ".git").mkdir()

            with patch(
                "subprocess.run",
                side_effect=subprocess.CalledProcessError(returncode=128, cmd=["git", "ls-files"]),
            ):
                entries = get_root_entries(temp_path)

            self.assertIn("README.md", entries)
            self.assertIn("src", entries)
            self.assertNotIn(".git", entries)

    def test_get_root_entries_oserror_fallback(self) -> None:
        """get_root_entries falls back to filesystem scanning when subprocess raises OSError."""
        with tempfile.TemporaryDirectory() as temp_dir:
            temp_path = Path(temp_dir)
            (temp_path / "CONTRIBUTING.md").write_text("Guide\n", encoding="utf-8")
            (temp_path / "tools").mkdir()
            (temp_path / ".git").mkdir()

            with patch("subprocess.run", side_effect=OSError("permission denied")):
                entries = get_root_entries(temp_path)

            self.assertIn("CONTRIBUTING.md", entries)
            self.assertIn("tools", entries)
            self.assertNotIn(".git", entries)

    def test_get_root_entries_empty_stdout_fallback(self) -> None:
        """get_root_entries falls back to filesystem scanning when git output is empty."""
        with tempfile.TemporaryDirectory() as temp_dir:
            temp_path = Path(temp_dir)
            (temp_path / "Makefile").write_text("all:\n", encoding="utf-8")
            (temp_path / ".git").mkdir()

            completed = subprocess.CompletedProcess(
                args=["git", "ls-files"], returncode=0, stdout=""
            )
            with patch("subprocess.run", return_value=completed):
                entries = get_root_entries(temp_path)

            self.assertIn("Makefile", entries)
            self.assertNotIn(".git", entries)

    def test_get_root_entries_git_command_disables_path_quoting(self) -> None:
        """git ls-files is invoked with -c core.quotePath=false."""
        with tempfile.TemporaryDirectory() as temp_dir:
            temp_path = Path(temp_dir)
            completed = subprocess.CompletedProcess(
                args=["git"], returncode=0, stdout="README.md\ntools/validate/validate.py\n"
            )
            with patch("subprocess.run", return_value=completed) as run_mock:
                entries = get_root_entries(temp_path)

        self.assertEqual(entries, ["README.md", "tools"])
        run_mock.assert_called_once()
        self.assertEqual(
            run_mock.call_args.args[0],
            [
                "git",
                "-c",
                "core.quotePath=false",
                "ls-files",
                "--cached",
                "--others",
                "--exclude-standard",
            ],
        )
        self.assertEqual(run_mock.call_args.kwargs["cwd"], temp_path)

    def test_get_root_entries_handles_non_ascii_paths(self) -> None:
        """Non-ASCII root paths from git output are preserved without quoting."""
        with tempfile.TemporaryDirectory() as temp_dir:
            temp_path = Path(temp_dir)
            completed = subprocess.CompletedProcess(
                args=["git"],
                returncode=0,
                stdout="README.md\nÜber/datei.toml\ndocs/notes.md\n",
            )
            with patch("subprocess.run", return_value=completed):
                entries = get_root_entries(temp_path)
        self.assertEqual(entries, ["README.md", "docs", "Über"])

    def test_main_clean_repo_succeeds(self) -> None:
        """main exits 0 on the current clean repository."""
        stdout_buf = io.StringIO()
        stderr_buf = io.StringIO()
        with patch("sys.stdout", stdout_buf), patch("sys.stderr", stderr_buf):
            exit_code = main([])
        self.assertEqual(exit_code, 0)
        self.assertIn("OK: all root entries match allow-list", stdout_buf.getvalue())
        self.assertEqual(stderr_buf.getvalue(), "")

    def test_main_failure_reports_stray_files_to_stderr(self) -> None:
        """main exits 1 and writes unexpected files to stderr when found."""
        stdout_buf = io.StringIO()
        stderr_buf = io.StringIO()
        with (
            patch(
                "tools.validate.check_root_files.get_root_entries",
                return_value=["README.md", "diff.txt"],
            ),
            patch("sys.stdout", stdout_buf),
            patch("sys.stderr", stderr_buf),
        ):
            exit_code = main([])
        self.assertEqual(exit_code, 1)
        self.assertIn("ERROR: Unexpected file(s) found in repository root:", stderr_buf.getvalue())
        self.assertIn("diff.txt", stderr_buf.getvalue())

    def test_main_rejects_nonexistent_root(self) -> None:
        """main exits 2 with stderr diagnostic when --root does not exist."""
        stdout_buf = io.StringIO()
        stderr_buf = io.StringIO()
        missing = Path("/tmp/this-path-should-not-exist-root-files-test")
        with patch("sys.stdout", stdout_buf), patch("sys.stderr", stderr_buf):
            exit_code = main(["--root", str(missing)])
        self.assertEqual(exit_code, 2)
        self.assertEqual(stdout_buf.getvalue(), "")
        self.assertIn("ERROR: --root does not exist:", stderr_buf.getvalue())
        self.assertIn(str(missing), stderr_buf.getvalue())

    def test_main_rejects_non_directory_root(self) -> None:
        """main exits 2 with stderr diagnostic when --root is a regular file."""
        with tempfile.TemporaryDirectory() as temp_dir:
            root_file = Path(temp_dir) / "not_a_dir.txt"
            root_file.write_text("x\n", encoding="utf-8")
            stdout_buf = io.StringIO()
            stderr_buf = io.StringIO()
            with patch("sys.stdout", stdout_buf), patch("sys.stderr", stderr_buf):
                exit_code = main(["--root", str(root_file)])
        self.assertEqual(exit_code, 2)
        self.assertEqual(stdout_buf.getvalue(), "")
        self.assertIn("ERROR: --root must be a directory:", stderr_buf.getvalue())
        self.assertIn(str(root_file), stderr_buf.getvalue())

    def test_main_accepts_valid_directory_root(self) -> None:
        """main exits 0 when --root is a valid directory with allowed entries."""
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            (root / "README.md").write_text("ok\n", encoding="utf-8")
            (root / "tools").mkdir()
            stdout_buf = io.StringIO()
            stderr_buf = io.StringIO()
            with (
                patch(
                    "tools.validate.check_root_files.get_root_entries",
                    return_value=["README.md", "tools"],
                ),
                patch("sys.stdout", stdout_buf),
                patch("sys.stderr", stderr_buf),
            ):
                exit_code = main(["--root", str(root)])
        self.assertEqual(exit_code, 0)
        self.assertIn("OK: all root entries match allow-list", stdout_buf.getvalue())
        self.assertEqual(stderr_buf.getvalue(), "")


if __name__ == "__main__":
    unittest.main()

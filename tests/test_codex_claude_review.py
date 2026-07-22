from __future__ import annotations

import argparse
import importlib.util
from pathlib import Path
import subprocess
import tempfile
import unittest


SCRIPT = (
    Path(__file__).resolve().parents[1]
    / "scripts"
    / "run_claude_review.py"
)
SPEC = importlib.util.spec_from_file_location("run_claude_review", SCRIPT)
assert SPEC and SPEC.loader
review = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(review)


def make_args(**overrides: object) -> argparse.Namespace:
    values: dict[str, object] = {
        "scope": [],
        "max_file_mb": 2.0,
        "max_total_mb": 80.0,
        "max_files": 6000,
    }
    values.update(overrides)
    return argparse.Namespace(**values)


class SnapshotSecurityTests(unittest.TestCase):
    def test_scope_limits_files_copied_to_snapshot(self) -> None:
        with tempfile.TemporaryDirectory() as project_dir, tempfile.TemporaryDirectory() as snapshot_dir:
            project = Path(project_dir)
            (project / "src").mkdir()
            (project / "docs").mkdir()
            (project / "src" / "app.py").write_text("print('ok')\n", encoding="utf-8")
            (project / "docs" / "private.md").write_text("private\n", encoding="utf-8")

            review.build_snapshot(project, Path(snapshot_dir), make_args(scope=["src"]))

            self.assertTrue((Path(snapshot_dir) / "src" / "app.py").is_file())
            self.assertFalse((Path(snapshot_dir) / "docs" / "private.md").exists())

    def test_scope_also_limits_git_metadata(self) -> None:
        with tempfile.TemporaryDirectory() as project_dir, tempfile.TemporaryDirectory() as snapshot_dir:
            project = Path(project_dir)
            subprocess.run(["git", "init", "-q", str(project)], check=True)
            (project / "src").mkdir()
            (project / "docs").mkdir()
            (project / "src" / "app.py").write_text("print('ok')\n", encoding="utf-8")
            (project / "docs" / "private-name.md").write_text("private\n", encoding="utf-8")

            review.build_snapshot(project, Path(snapshot_dir), make_args(scope=["src"]))

            summary = (Path(snapshot_dir) / ".review-meta" / "snapshot-summary.md").read_text(
                encoding="utf-8"
            )
            self.assertNotIn("docs/", summary)

    def test_scope_rejects_paths_outside_project(self) -> None:
        with tempfile.TemporaryDirectory() as project_dir:
            project = Path(project_dir)
            with self.assertRaisesRegex(ValueError, "scope"):
                review.validate_scope(project, ["../outside"])

    def test_snapshot_blocks_secret_content_in_normal_filename(self) -> None:
        with tempfile.TemporaryDirectory() as project_dir, tempfile.TemporaryDirectory() as snapshot_dir:
            project = Path(project_dir)
            fake_token = "sk-" + "ant-api03-abcdefghijklmnopqrstuvwxyz123456"
            (project / "config.json").write_text(
                '{"api_key": "' + fake_token + '"}\n',
                encoding="utf-8",
            )

            with self.assertRaisesRegex(ValueError, "sensitive content"):
                review.build_snapshot(project, Path(snapshot_dir), make_args())

    def test_common_credential_files_are_excluded(self) -> None:
        with tempfile.TemporaryDirectory() as project_dir, tempfile.TemporaryDirectory() as snapshot_dir:
            project = Path(project_dir)
            (project / ".npmrc").write_text("//registry.example/:_authToken=value\n", encoding="utf-8")
            (project / "main.py").write_text("print('ok')\n", encoding="utf-8")

            stats = review.build_snapshot(project, Path(snapshot_dir), make_args())

            self.assertFalse((Path(snapshot_dir) / ".npmrc").exists())
            self.assertEqual(stats["omitted"]["secret"], 1)

    def test_binary_file_with_unknown_extension_is_excluded(self) -> None:
        with tempfile.TemporaryDirectory() as project_dir, tempfile.TemporaryDirectory() as snapshot_dir:
            project = Path(project_dir)
            (project / "payload.data").write_bytes(b"abc\x00def")

            stats = review.build_snapshot(project, Path(snapshot_dir), make_args())

            self.assertFalse((Path(snapshot_dir) / "payload.data").exists())
            self.assertEqual(stats["omitted"]["binary"], 1)


class ArgumentSafetyTests(unittest.TestCase):
    def test_output_refuses_to_overwrite_existing_file(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            output = Path(temp_dir) / "review.md"
            output.write_text("existing\n", encoding="utf-8")

            with self.assertRaisesRegex(ValueError, "already exists"):
                review.validate_output_path(output, overwrite=False)

    def test_minimal_environment_does_not_forward_tokens(self) -> None:
        env = review.minimal_claude_env(
            {
                "PATH": "/usr/bin",
                "HOME": "/tmp/home",
                "LANG": "en_US.UTF-8",
                "AWS_SECRET_ACCESS_KEY": "secret",
                "OPENAI_API_KEY": "secret",
            }
        )

        self.assertEqual(env["PATH"], "/usr/bin")
        self.assertEqual(env["HOME"], "/tmp/home")
        self.assertNotIn("AWS_SECRET_ACCESS_KEY", env)
        self.assertNotIn("OPENAI_API_KEY", env)

    def test_numeric_limits_must_be_positive_and_finite(self) -> None:
        with self.assertRaisesRegex(ValueError, "max-files"):
            review.validate_limits(make_args(max_files=0))
        with self.assertRaisesRegex(ValueError, "max-file-mb"):
            review.validate_limits(make_args(max_file_mb=float("nan")))


if __name__ == "__main__":
    unittest.main()

#!/usr/bin/env python3
"""Tests for testbench-image.py. Run: python3 scripts/it/test_testbench_image.py"""

import importlib.util
import subprocess
import tempfile
import unittest
from pathlib import Path

SPEC = importlib.util.spec_from_file_location(
    "testbench_image", Path(__file__).resolve().parent / "testbench-image.py"
)
tbi = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(tbi)

MODULE = "github.com/wso2/api-platform/tests/framework"


def write(root, relative, text):
    path = Path(root) / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def git(repo, *args):
    return subprocess.run(["git", "-C", str(repo), *args], check=True, text=True,
                          capture_output=True).stdout.strip()


def api_platform(root, testbench="package testbench\n", go_mod="module x\n", other="package core\n"):
    """A repository shaped like api-platform, with one commit on main."""
    write(root, "tests/framework/testbench/server.go", testbench)
    write(root, "tests/framework/testbench/Dockerfile", "FROM scratch\n")
    write(root, "tests/framework/go.mod", go_mod)
    write(root, "tests/framework/go.sum", "")
    write(root, "tests/framework/core/core.go", other)
    git(root, "init", "--quiet", "--initial-branch=main")
    git(root, "config", "uploadpack.allowFilter", "true")  # serve the blobless clone as GitHub does
    git(root, "add", ".")
    git(root, "-c", "user.name=t", "-c", "user.email=t@example.com", "commit", "--quiet", "-m", "c")
    return git(root, "rev-parse", "HEAD")


def commit_change(root, relative, text):
    write(root, relative, text)
    git(root, "add", ".")
    git(root, "-c", "user.name=t", "-c", "user.email=t@example.com", "commit", "--quiet", "-m", "c")


class KeyTests(unittest.TestCase):
    def test_the_key_depends_on_every_hash(self):
        key = tbi.cache_key(["a", "b", "c"])
        self.assertRegex(key, r"^testbench-[0-9a-f]{20}$")
        self.assertEqual(key, tbi.cache_key(["a", "b", "c"]))
        self.assertNotEqual(key, tbi.cache_key(["a", "b", "d"]))
        self.assertNotEqual(key, tbi.cache_key(["x", "b", "c"]))

    def test_the_key_changes_with_the_script(self):
        key = tbi.cache_key(["a", "b", "c"])
        original = tbi.recipe_digest
        try:
            tbi.recipe_digest = lambda: "a changed script"
            self.assertNotEqual(key, tbi.cache_key(["a", "b", "c"]))
        finally:
            tbi.recipe_digest = original

    def test_the_key_needs_one_hash_per_path(self):
        with self.assertRaises(ValueError):
            tbi.cache_key(["a", "b"])

    def test_the_image_is_a_local_name_derived_from_the_key(self):
        self.assertEqual("apip-testbench:0123456789abcdef0123",
                         tbi.image_for("testbench-0123456789abcdef0123"))


class ImportTests(unittest.TestCase):
    def test_reads_single_grouped_and_aliased_imports(self):
        source = (
            '// Copyright, see http://www.apache.org/licenses/LICENSE-2.0\n'
            'package echo\n\n'
            'import "fmt"\n'
            'import (\n'
            '\t"net/http" // the server\n'
            '\t_ "embed"\n'
            '\tlog "log/slog"\n'
            '\t`strings`\n'
            ')\n\n'
            'func main() {}\n'
            'var s = "import \\"not/this\\""\n'
        )
        self.assertEqual(["fmt", "net/http", "embed", "log/slog", "strings"], tbi.import_paths(source))

    def test_ignores_imports_inside_comments(self):
        source = (
            '/*\n * Copyright, see http://www.apache.org/licenses/LICENSE-2.0\n */\n\n'
            'package echo\n\n'
            '/*\nimport "github.com/x/commented"\n*/\n'
            '// import "github.com/x/line-comment"\n'
            'import (\n'
            '\t/* "github.com/x/inline" */ "fmt"\n'
            '\t"net/url" // a "quoted" note\n'
            ')\n'
        )
        self.assertEqual(["fmt", "net/url"], tbi.import_paths(source))

    def test_a_comment_opener_inside_a_line_comment_hides_no_import(self):
        source = (
            'package echo\n\n'
            '// paths look like /api/* here\n'
            f'import "{MODULE}/core/catalog"\n\n'
            'var glob = "*/"\n'
        )
        self.assertEqual([f"{MODULE}/core/catalog"], tbi.import_paths(source))

    def test_a_commented_framework_import_is_not_flagged(self):
        with tempfile.TemporaryDirectory() as tmp:
            write(tmp, "server.go", f'package testbench\n\n/*\nimport "{MODULE}/core/catalog"\n*/\nimport "fmt"\n')
            self.assertEqual([], tbi.foreign_imports(tmp))
            write(tmp, "server.go", f'package testbench\n\nimport "{MODULE}/core/catalog"\n')
            self.assertEqual([("server.go", f"{MODULE}/core/catalog")], tbi.foreign_imports(tmp))

    def test_flags_framework_packages_outside_the_testbench_in_non_test_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            write(tmp, "server.go", f'package testbench\n\nimport "{MODULE}/testbench/services/echo"\n')
            write(tmp, "services/aws/aws.go",
                  f'package aws\n\nimport (\n\t"{MODULE}/core/util/testpki"\n\t"{MODULE}"\n)\n')
            write(tmp, "services/aws/aws_test.go", f'package aws\n\nimport "{MODULE}/core/catalog"\n')
            write(tmp, "services/other/other.go", 'package other\n\nimport "github.com/wso2/api-platform/sdk"\n')
            self.assertEqual(
                [("services/aws/aws.go", f"{MODULE}/core/util/testpki"), ("services/aws/aws.go", MODULE)],
                tbi.foreign_imports(tmp),
            )

    def test_the_import_check_fails_with_a_way_forward(self):
        with tempfile.TemporaryDirectory() as tmp:
            write(tmp, "server.go", f'package testbench\n\nimport "{MODULE}/core/catalog"\n')
            with self.assertRaisesRegex(tbi.Failure, r"abc123.*server\.go imports .*core/catalog.*KEY_DIRS"):
                tbi.check_imports(tmp, "abc123")
            write(tmp, "server.go", 'package testbench\n\nimport "fmt"\n')
            tbi.check_imports(tmp, "abc123")

    def test_a_backquoted_framework_import_is_flagged_too(self):
        with tempfile.TemporaryDirectory() as tmp:
            write(tmp, "server.go", f'package testbench\n\nimport `{MODULE}/core/catalog`\n')
            self.assertEqual([("server.go", f"{MODULE}/core/catalog")], tbi.foreign_imports(tmp))

    def test_a_folder_added_to_the_key_may_be_imported(self):
        with tempfile.TemporaryDirectory() as tmp:
            write(tmp, "server.go", f'package testbench\n\nimport "{MODULE}/core/util/testpki"\n')
            self.assertEqual(1, len(tbi.foreign_imports(tmp)))
            original = tbi.KEY_DIRS
            try:
                tbi.KEY_DIRS = original + ["tests/framework/core/util/testpki"]
                self.assertEqual([], tbi.foreign_imports(tmp))
            finally:
                tbi.KEY_DIRS = original


class LoadTests(unittest.TestCase):
    def test_reads_the_image_name_from_docker_load(self):
        self.assertEqual("apip-testbench:v1-abc",
                         tbi.loaded_image("Loading layer 1/1\nLoaded image: apip-testbench:v1-abc\n"))
        self.assertIsNone(tbi.loaded_image("Loaded image ID: sha256:abc\n"))

    def test_a_missing_archive_is_a_clear_failure(self):
        with self.assertRaisesRegex(tbi.Failure, "was not handed to this job"):
            tbi.load("/nonexistent/testbench.tar.gz")


class ResolveTests(unittest.TestCase):
    def resolve(self, origin, tmp):
        return tbi.resolve(Path(tmp) / "work", repo_url=f"file://{origin}")

    def test_resolves_the_commit_and_keeps_the_key_while_the_testbench_is_unchanged(self):
        with tempfile.TemporaryDirectory() as origin, tempfile.TemporaryDirectory() as tmp:
            sha = api_platform(origin)
            first = self.resolve(origin, tmp)
            self.assertEqual(sha, first["sha"])
            self.assertEqual(tbi.image_for(first["key"]), first["image"])

            commit_change(origin, "tests/framework/core/core.go", "package core\n\n// changed\n")
            second = self.resolve(origin, tmp)
            self.assertNotEqual(first["sha"], second["sha"])
            self.assertEqual(first["key"], second["key"])

    def test_a_change_to_the_testbench_or_the_module_files_changes_the_key(self):
        with tempfile.TemporaryDirectory() as origin, tempfile.TemporaryDirectory() as tmp:
            api_platform(origin)
            keys = {self.resolve(origin, tmp)["key"]}
            for path, text in (("tests/framework/testbench/server.go", "package testbench\n// x\n"),
                               ("tests/framework/testbench/Dockerfile", "FROM busybox\n"),
                               ("tests/framework/go.mod", "module y\n"),
                               ("tests/framework/go.sum", "y v1 h1:x\n")):
                commit_change(origin, path, text)
                keys.add(self.resolve(origin, tmp)["key"])
            self.assertEqual(5, len(keys))

    def test_a_moved_testbench_is_a_clear_failure(self):
        with tempfile.TemporaryDirectory() as origin, tempfile.TemporaryDirectory() as tmp:
            api_platform(origin)
            git(origin, "rm", "--quiet", "-r", "tests/framework/testbench")
            git(origin, "-c", "user.name=t", "-c", "user.email=t@example.com", "commit", "--quiet", "-m", "c")
            with self.assertRaisesRegex(tbi.Failure, "did the testbench move"):
                self.resolve(origin, tmp)

    def test_a_git_failure_is_reported_as_itself_not_as_a_moved_testbench(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(tbi.Failure) as caught:
                tbi.key_of_checkout(tmp)  # not a git repository
            self.assertIn("exit code 128", str(caught.exception))
            self.assertNotIn("did the testbench move", str(caught.exception))

    def test_checks_out_only_the_framework(self):
        with tempfile.TemporaryDirectory() as origin, tempfile.TemporaryDirectory() as tmp:
            api_platform(origin)
            write(origin, "gateway/big.txt", "x")
            git(origin, "add", ".")
            git(origin, "-c", "user.name=t", "-c", "user.email=t@example.com", "commit", "--quiet", "-m", "c")
            work = Path(tmp) / "work"
            tbi.resolve(work, repo_url=f"file://{origin}")
            context = tbi.checkout_framework(work)
            self.assertTrue((context / "testbench" / "Dockerfile").is_file())
            self.assertFalse((work / "gateway").exists())


if __name__ == "__main__":
    unittest.main()

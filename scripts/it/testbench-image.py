#!/usr/bin/env python3
"""
Provide the testbench image the integration suites run on, built from api-platform's source.

The testbench is one container that serves every mock service the suites call. Its source lives in
api-platform, in tests/framework/testbench, and the suites always run it from api-platform main: a
testbench change reaches them once it is merged, with no framework release and no image registry.
The framework itself stays pinned in tests/it/go.mod.

One commit of api-platform main is resolved once and every build of a run uses it, so the jobs of
a run test the same testbench even when main moves while they run. The image is named after a key
computed from what goes into it: the git hashes of tests/framework/testbench (which holds the
Dockerfile) and of the module's go.mod and go.sum, and a hash of this script, which decides how
the image is built and saved. A commit that changes none of these gives the same key, so a cached
image of that key is still the right one.

The key holds because the testbench binary compiles only packages under the folders in KEY_DIRS.
The build checks this and fails when the testbench imports another package of the framework
module, whose changes the key would miss; add its folder to KEY_DIRS before allowing such an
import.

Commands (progress goes to stderr; values go to stdout):
  resolve --workdir DIR   Fetch the commit (folder listings only, no file contents) into DIR and
                          print sha=, key= and image= lines, the form GITHUB_OUTPUT takes.
  build --workdir DIR --out FILE
                          Check out tests/framework in DIR, build the image and save it to FILE
                          as a gzip-compressed docker save archive.
  load FILE               Load an archive written by build and print the image it holds.
  local                   For a local run: print the image to run, building it when needed. With
                          API_PLATFORM_DIR set, builds the testbench of that checkout as it is on
                          disk; otherwise resolves api-platform main and reuses an image of its key
                          that is already on this machine.
"""

import argparse
import hashlib
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

REPO_URL = "https://github.com/wso2/api-platform.git"
REF = "main"
FRAMEWORK_DIR = "tests/framework"
TESTBENCH_DIR = FRAMEWORK_DIR + "/testbench"
DOCKERFILE = "testbench/Dockerfile"  # relative to FRAMEWORK_DIR, the build context
MODULE = "github.com/wso2/api-platform/tests/framework"
# The folders whose content decides the image. The testbench may import framework packages only
# from these, so the key sees every change to the code it compiles.
KEY_DIRS = [TESTBENCH_DIR]
KEY_FILES = [FRAMEWORK_DIR + "/go.mod", FRAMEWORK_DIR + "/go.sum"]
IMAGE_REPOSITORY = "apip-testbench"
LOCAL_IMAGE = IMAGE_REPOSITORY + ":local"

IMPORT_LINE_RE = re.compile(r'^\s*(?:[A-Za-z_.][\w.]*\s+)?(?:"([^"]+)"|`([^`]+)`)')
LOADED_RE = re.compile(r"^Loaded image:\s*(\S+)\s*$", re.MULTILINE)


class Failure(Exception):
    """A problem to report on one line, without a traceback."""


def log(message):
    print(message, file=sys.stderr, flush=True)


def run(args, cwd=None, capture=False):
    """Run a command; return its stdout when capture is set. Raise Failure when it fails."""
    try:
        result = subprocess.run(
            args, cwd=cwd, check=True, text=True,
            stdout=subprocess.PIPE if capture else sys.stderr,
        )
    except FileNotFoundError as err:
        raise Failure(f"{args[0]} is not installed: {err}") from err
    except subprocess.CalledProcessError as err:
        raise Failure(f"`{' '.join(args)}` failed with exit code {err.returncode}") from err
    return result.stdout.strip() if capture else None


def key_paths():
    """The api-platform paths whose content decides the image, relative to its root."""
    return KEY_DIRS + KEY_FILES


def recipe_digest():
    """A hash of this script. It decides how the image is built and saved, so it is in the key."""
    return hashlib.sha256(Path(__file__).read_bytes()).hexdigest()


def cache_key(hashes):
    """The key of an image built from content with these git hashes, one per key_paths() entry."""
    if len(hashes) != len(key_paths()):
        raise ValueError(f"expected {len(key_paths())} hashes, got {len(hashes)}")
    lines = [f"{path} {digest}" for path, digest in zip(key_paths(), hashes)]
    lines.append(f"recipe {recipe_digest()}")
    return "testbench-" + hashlib.sha256("\n".join(lines).encode()).hexdigest()[:20]


def image_for(key):
    """The local image name of a key: a name no registry serves, so nothing tries to pull it."""
    return f"{IMAGE_REPOSITORY}:{key.removeprefix('testbench-')}"


def strip_comments(source):
    """Go source with its comments blanked out. Strings and line breaks are kept, so the import
    lines stay where they were and text inside a comment is never read as an import."""
    out, i, n = [], 0, len(source)
    while i < n:
        two = source[i:i + 2]
        if two == "//":
            end = source.find("\n", i)
            end = n if end < 0 else end
            out.append(" " * (end - i))
            i = end
        elif two == "/*":
            end = source.find("*/", i + 2)
            end = n if end < 0 else end + 2
            out.append("".join(ch if ch == "\n" else " " for ch in source[i:end]))
            i = end
        elif source[i] in "\"'`":
            quote, end = source[i], i + 1
            while end < n and source[end] != quote:
                if quote != "`" and source[end] == "\\":
                    end += 1  # skip the escaped character
                elif quote != "`" and source[end] == "\n":
                    break  # an unterminated string ends at the line
                end += 1
            end = min(end + 1, n)
            out.append(source[i:end])
            i = end
        else:
            out.append(source[i])
            i += 1
    return "".join(out)


def import_paths(source):
    """The import paths of one Go source file, ignoring anything inside comments."""
    paths, in_block = [], False

    def add(text):
        match = IMPORT_LINE_RE.match(text)
        if match:
            paths.append(match.group(1) or match.group(2))

    for raw in strip_comments(source).splitlines():
        line = raw.strip()
        if in_block:
            if line.startswith(")"):
                in_block = False
                continue
            add(line)
        elif line.startswith("import"):
            rest = line[len("import"):].strip()
            if rest.startswith("("):
                in_block = True
                add(rest[1:])
            else:
                add(rest)
        elif line.startswith(("func ", "type ", "var ", "const ")):
            break  # imports come before any declaration
    return paths


def allowed_packages():
    """The framework package paths the testbench may import: those under the folders in KEY_DIRS."""
    return [MODULE + "/" + folder.removeprefix(FRAMEWORK_DIR + "/") for folder in KEY_DIRS]


def foreign_imports(testbench_dir):
    """(file, import) pairs where the testbench's non-test code imports a framework package that
    is outside the folders in KEY_DIRS."""
    root = Path(testbench_dir)
    allowed = allowed_packages()
    found = []
    for path in sorted(root.rglob("*.go")):
        if path.name.endswith("_test.go"):
            continue
        for imported in import_paths(path.read_text(encoding="utf-8")):
            in_module = imported == MODULE or imported.startswith(MODULE + "/")
            in_key = any(imported == a or imported.startswith(a + "/") for a in allowed)
            if in_module and not in_key:
                found.append((str(path.relative_to(root)), imported))
    return found


def check_imports(testbench_dir, commit):
    found = foreign_imports(testbench_dir)
    if found:
        listed = "; ".join(f"{name} imports {imported}" for name, imported in found)
        raise Failure(
            f"the testbench at api-platform {commit} imports framework packages that the image "
            f"key does not cover ({listed}). Add their folders to KEY_DIRS in "
            f"scripts/it/testbench-image.py, which widens both the key and this check."
        )


def fetch(workdir, repo_url=REPO_URL, ref=REF):
    """Clone ref of repo_url into workdir with folder listings only, and return its commit."""
    workdir = Path(workdir)
    if workdir.exists():
        shutil.rmtree(workdir)
    run(["git", "clone", "--quiet", "--filter=blob:none", "--no-checkout", "--depth=1",
         "--branch", ref, repo_url, str(workdir)])
    return run(["git", "-C", str(workdir), "rev-parse", "HEAD"], capture=True)


def key_of_checkout(workdir):
    hashes = []
    for path in key_paths():
        # With --verify --quiet, a path the commit lacks exits 1 without a message. Any other
        # problem exits 128, and git prints its own message to stderr.
        args = ["git", "-C", str(workdir), "rev-parse", "--verify", "--quiet", f"HEAD:{path}"]
        try:
            result = subprocess.run(args, text=True, stdout=subprocess.PIPE)
        except FileNotFoundError as err:
            raise Failure(f"git is not installed: {err}") from err
        if result.returncode == 1:
            raise Failure(f"api-platform has no {path} at this commit; did the testbench move?")
        if result.returncode != 0:
            raise Failure(f"could not read {path} in {workdir}: `{' '.join(args)}` failed "
                          f"with exit code {result.returncode}")
        hashes.append(result.stdout.strip())
    return cache_key(hashes)


def resolve(workdir, repo_url=REPO_URL, ref=REF):
    commit = fetch(workdir, repo_url, ref)
    key = key_of_checkout(workdir)
    log(f"api-platform {ref} is at {commit}; testbench key {key}")
    return {"sha": commit, "key": key, "image": image_for(key)}


def checkout_framework(workdir):
    run(["git", "-C", str(workdir), "sparse-checkout", "set", FRAMEWORK_DIR])
    run(["git", "-C", str(workdir), "checkout", "--quiet"])
    context = Path(workdir) / FRAMEWORK_DIR
    if not (context / DOCKERFILE).is_file():
        raise Failure(f"api-platform has no {FRAMEWORK_DIR}/{DOCKERFILE}; did the testbench move?")
    return context


def docker_build(context, image, commit):
    log(f"Building {image} from api-platform {commit}")
    try:
        # --load puts the image in the local image store even when the default builder is a
        # container builder (docker/setup-buildx-action makes one), which keeps it to itself.
        run(["docker", "build", "--load", "--file", str(Path(context) / DOCKERFILE), "--tag", image,
             "--label", f"org.opencontainers.image.revision={commit}",
             "--label", "org.opencontainers.image.source=https://github.com/wso2/api-platform",
             str(context)])
    except Failure as err:
        raise Failure(f"the testbench at api-platform {commit} did not build: {err}") from err


def build(workdir, out):
    commit = run(["git", "-C", str(workdir), "rev-parse", "HEAD"], capture=True)
    image = image_for(key_of_checkout(workdir))
    context = checkout_framework(workdir)
    check_imports(context / "testbench", commit)
    docker_build(context, image, commit)
    out = Path(out)
    out.parent.mkdir(parents=True, exist_ok=True)
    log(f"Saving {image} to {out}")
    with open(out, "wb") as archive:
        save = subprocess.Popen(["docker", "save", image], stdout=subprocess.PIPE)
        gzip = subprocess.run(["gzip", "-1"], stdin=save.stdout, stdout=archive)
        save.stdout.close()
        if save.wait() != 0 or gzip.returncode != 0:
            raise Failure(f"could not save {image} to {out}")
    return image


def loaded_image(output):
    """The image name in the output of docker load, or None."""
    match = LOADED_RE.search(output)
    return match.group(1) if match else None


def load(archive):
    if not Path(archive).is_file():
        raise Failure(f"{archive} does not exist; the testbench image was not handed to this job")
    image = loaded_image(run(["docker", "load", "--input", str(archive)], capture=True))
    if not image:
        raise Failure(f"docker load of {archive} named no image")
    return image


def image_exists(image):
    return subprocess.run(["docker", "image", "inspect", image], stdout=subprocess.DEVNULL,
                          stderr=subprocess.DEVNULL).returncode == 0


def local():
    checkout = os.environ.get("API_PLATFORM_DIR", "")
    if checkout:
        context = Path(checkout).expanduser().resolve() / FRAMEWORK_DIR
        if not (context / DOCKERFILE).is_file():
            raise Failure(f"API_PLATFORM_DIR={checkout} has no {FRAMEWORK_DIR}/{DOCKERFILE}")
        check_imports(context / "testbench", f"checkout {checkout}")
        docker_build(context, LOCAL_IMAGE, f"checkout {checkout}")
        return LOCAL_IMAGE
    with tempfile.TemporaryDirectory(prefix="api-platform-") as tmp:
        workdir = Path(tmp) / "api-platform"
        resolved = resolve(workdir)
        if image_exists(resolved["image"]):
            log(f"Reusing {resolved['image']}, already on this machine")
            return resolved["image"]
        context = checkout_framework(workdir)
        check_imports(context / "testbench", resolved["sha"])
        docker_build(context, resolved["image"], resolved["sha"])
        return resolved["image"]


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0].strip())
    commands = parser.add_subparsers(dest="command", required=True)
    resolve_cmd = commands.add_parser("resolve")
    resolve_cmd.add_argument("--workdir", required=True)
    build_cmd = commands.add_parser("build")
    build_cmd.add_argument("--workdir", required=True)
    build_cmd.add_argument("--out", required=True)
    load_cmd = commands.add_parser("load")
    load_cmd.add_argument("archive")
    commands.add_parser("local")
    args = parser.parse_args(argv)

    try:
        if args.command == "resolve":
            for name, value in resolve(args.workdir).items():
                print(f"{name}={value}")
        elif args.command == "build":
            build(args.workdir, args.out)
        elif args.command == "load":
            print(load(args.archive))
        else:
            print(local())
    except Failure as err:
        print(f"testbench image: {err}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())

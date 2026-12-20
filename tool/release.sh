#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
exec python3 - "$@" <<'PY'
import re
import subprocess
import sys
import tomllib
from pathlib import Path


def git(*args):
    return subprocess.check_output(["git", *args], text=True).strip()


def version(value):
    if not re.fullmatch(r"(?:0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*)){2}", value):
        sys.exit("Expected X.Y.Z")
    return tuple(map(int, value.split(".")))


if len(sys.argv) != 2:
    sys.exit("Usage: tool/release.sh X.Y.Z")
new = sys.argv[1]
version(new)
tag = "v" + new
if git("branch", "--show-current") != "main":
    sys.exit("Run on main in the release checkout or an isolated clone")
if git("status", "--porcelain", "--untracked-files=all"):
    sys.exit("Expected a clean checkout")
if git("tag", "--list", tag, tag + "+*"):
    sys.exit("Version already tagged")

files = ["Cargo.toml", "Cargo.lock", "CHANGELOG.md"]
manifest, lock, log = [Path(name).read_bytes().decode() for name in files]
workspace = tomllib.loads(manifest)["workspace"]
old = workspace["package"]["version"]
if version(new) <= version(old):
    sys.exit("Version must increase")
manifest = manifest.replace(f'[workspace.package]\nversion = "{old}"',
                            f'[workspace.package]\nversion = "{new}"', 1)
if tomllib.loads(manifest)["workspace"]["package"]["version"] != new:
    sys.exit("Unexpected workspace manifest")

packages = tomllib.loads(lock)["package"]
for member in workspace["members"]:
    package = tomllib.loads(Path(member, "Cargo.toml").read_text())["package"]
    name = package["name"]
    entries = [p for p in packages if p["name"] == name]
    if package["version"] != {"workspace": True} or len(entries) != 1 or "source" in entries[0]:
        sys.exit(f"Unexpected workspace package: {name}")
    key = f'[[package]]\nname = "{name}"\nversion = '
    if lock.count(key + f'"{old}"') != 1:
        sys.exit(f"Inconsistent lockfile: {name}")
    lock = lock.replace(key + f'"{old}"', key + f'"{new}"')

sections = re.split(r"^## (.*)$", log, flags=re.M)
if (sections[1:2] != ["Unreleased"] or sections[1::2].count("Unreleased") != 1
        or not sections[2].strip() or new in sections[1::2]):
    sys.exit("Expected unique, nonempty Unreleased and no section for " + new)
log = re.sub(r"^## Unreleased$", f"## Unreleased\n\n## {new}", log, count=1, flags=re.M)
for name, content in zip(files, [manifest, lock, log]):
    Path(name).write_text(content)
print(git("commit", "--only", "-m", "chore(release): " + tag, "--", *files))
git("tag", "-a", tag, "-m", tag, "HEAD")
print(f"git push --atomic origin refs/heads/main refs/tags/{tag}")
PY

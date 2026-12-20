import hashlib
import json
import os
import re
import subprocess
import sys
import tomllib
from pathlib import Path


def require(condition, message):
    if not condition:
        sys.exit(message)


def gh(*args):
    return subprocess.check_output(["gh", *args])


repo = os.environ["GITHUB_REPOSITORY"]
tag = os.environ["GITHUB_REF_NAME"]
sha = os.environ["GITHUB_SHA"]
base = f"repos/{repo}"
title, _, build = tag.partition("+")
version = tomllib.loads(Path("Cargo.toml").read_text())["workspace"]["package"]["version"]
require(os.environ["GITHUB_EVENT_NAME"] == "push" and os.environ["GITHUB_REF_TYPE"] == "tag"
        and re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+(?:\+[0-9]+)?", tag)
        and title == "v" + version, "Expected a version tag push")

sections = re.split(r"^## (.*)$", Path("CHANGELOG.md").read_text(), flags=re.M)
require(sections[1::2].count(version) == 1, "Missing or duplicate changelog section")
notes = sections[2::2][sections[1::2].index(version)].strip()
require(notes, "Empty changelog section")
if build:
    notes += f"\n\nBuild {build}."
notes += """

### Downloads

Choose x86_64 or aarch64 and your OS (Linux glibc: gnu, musl: musl).
Download the standalone executable or the archive with the Tailscale library.
Keep that library beside the executable. Binaries are unsigned and macOS builds are not notarized.

Compare `shasum -a 256 <file>` or PowerShell `Get-FileHash <file> -Algorithm SHA256`
with `SHA256SUMS` before use. On Linux, rename the standalone executable to `concord` and run:

```sh
chmod +x concord
./concord run -c config.yaml
```
"""

root = Path("release-assets")
names = set()
for cpu in ("x86_64", "aarch64"):
    for system in ("unknown-linux-gnu", "unknown-linux-musl", "apple-darwin", "pc-windows-msvc"):
        stem = f"concord-{tag.replace('+', '.')}-{cpu}-{system}"
        suffixes = (".zip", ".exe") if "windows" in system else (".tar.gz", "")
        names.update(stem + suffix for suffix in suffixes)
require({p.name for p in root.iterdir()} == names | {"SHA256SUMS"}, "Unexpected release files")


def digest(file):
    require(file.is_file() and not file.is_symlink() and file.stat().st_size, f"Invalid {file}")
    with file.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


hashes = {name: digest(root / name) for name in names}
lines = (root / "SHA256SUMS").read_bytes().splitlines()
require(sorted(lines) == sorted(f"{h}  {n}".encode() for n, h in hashes.items()), "Checksum mismatch")
hashes["SHA256SUMS"] = digest(root / "SHA256SUMS")


def check_tag():
    obj = json.loads(gh("api", f"{base}/git/ref/tags/{tag}"))["object"]
    if obj["type"] == "tag":
        obj = json.loads(gh("api", f"{base}/git/tags/{obj['sha']}"))["object"]
    require(obj["type"] == "commit" and obj["sha"] == sha, "Tag moved")


check_tag()
endpoint = base + "/releases"
pages = json.loads(gh("api", endpoint, "--paginate", "--slurp"))
matches = [r for page in pages for r in page if r["tag_name"] == tag]
if any(not r["draft"] for r in matches):
    print("Already published")
    sys.exit(0)
require(len(matches) <= 1, "Ambiguous drafts")
if matches:
    release = matches[0]
    require(release["target_commitish"] == sha and release["name"] == title
            and release["body"].strip() == notes.strip(), "Unexpected draft")
else:
    release = json.loads(gh("api", endpoint, "-f", "tag_name=" + tag, "-f", "target_commitish=" + sha,
                            "-f", "name=" + title, "-f", "body=" + notes, "-F", "draft=true"))
url = f"{endpoint}/{release['id']}"


def uploaded():
    current = json.loads(gh("api", url))
    require(current["id"] == release["id"] and current["target_commitish"] == sha
            and current["draft"] and current["tag_name"] == tag and current["name"] == title
            and current["body"].strip() == notes.strip(), "Draft changed")
    assets = current["assets"]
    require(len({a["name"] for a in assets}) == len(assets), "Duplicate assets")
    return {a["name"]: a for a in assets}


def verified(asset):
    return asset["state"] == "uploaded" and asset.get("digest") == "sha256:" + hashes[asset["name"]]


existing = uploaded()
require(existing.keys() <= hashes.keys(), "Unexpected assets")
for name in hashes:
    if name in existing:
        asset = existing[name]
        if verified(asset):
            continue
        gh("api", "-X", "DELETE", f"{endpoint}/assets/{asset['id']}")
    gh("api", "-X", "POST", f"https://uploads.github.com/{url}/assets?name={name}",
       "-H", "Content-Type: application/octet-stream", "--input", str(root / name))
final = uploaded()
require(final.keys() == hashes.keys() and all(map(verified, final.values())), "Incomplete upload")
check_tag()
gh("api", "-X", "PATCH", url, "-F", "draft=false", "-F", "prerelease=false", "-f", "make_latest=true")

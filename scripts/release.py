#!/usr/bin/env python3
"""Check, prepare and resume releases of the three crates as one workspace."""
import argparse
import hashlib
import io
import json
from pathlib import Path
import re
import subprocess
import tarfile
import tomllib
from urllib.error import HTTPError
from urllib.request import Request, urlopen

CRATES = ("cie-mrz", "cie-emrtd", "cie-rs")
MANIFEST = Path("Cargo.toml")
CHANGELOG = Path("CHANGELOG.md")
VERSION = r"(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)"


def git(*args):
    return subprocess.check_output(["git", *args], text=True).strip()


def require(condition, message):
    if not condition:
        raise SystemExit(message)


def changesets():
    return sorted(Path(".changeset").glob("*.md"))


def version():
    value = tomllib.loads(MANIFEST.read_text())["workspace"]["package"]["version"]
    require(re.fullmatch(VERSION, value), f"Expected a stable version, got {value}")
    return value


def notes(v):
    first = re.split(r"^## ", CHANGELOG.read_text(), flags=re.M)
    require(len(first) > 1, "Missing changelog entry")
    title, _, body = first[1].partition("\n")
    require(title.split()[0:1] == [v] and body.strip(), f"Missing release notes for {v}")
    return body.strip()


def check(base=None):
    v = version()
    notes(v)
    workspace = tomllib.loads(MANIFEST.read_text())["workspace"]
    for name in CRATES[:-1]:
        require(workspace["dependencies"][name]["version"] == v, f"{name} must require {v}")
    metadata = json.loads(subprocess.check_output(
        ["cargo", "metadata", "--locked", "--format-version=1", "--no-deps"]
    ))
    packages = {p["name"]: p["version"] for p in metadata["packages"]}
    require(packages == dict.fromkeys(CRATES, v), f"Unexpected workspace versions: {packages}")
    for path in changesets():
        require(re.fullmatch(r"---\ndefault: (patch|minor|major)\n---\n\s*\S.*",
                             path.read_text(), re.S), f"Invalid changeset: {path}")
    if base:
        # HEAD is the tested merge of the PR into base, including pending changesets.
        changed = git("diff", "--no-renames", "--name-only", base, "HEAD").splitlines()
        if any(p.startswith(("src/", "crates/emrtd/src/", "crates/mrz/src/")) for p in changed):
            require(any(str(p) in changed for p in changesets()),
                    "Add a changeset for the source changes (knope document-change)")
    return v


def prepare():
    old = check()
    require(changesets(), "No pending changesets")
    subprocess.run(["knope", "prepare-release"], check=True)
    v = version()
    require(v != old and not changesets(), "Knope did not prepare a new version")
    text = MANIFEST.read_text()
    for name in CRATES[:-1]:
        pattern = rf'(?m)^({name} = \{{[^\n]*version = "){re.escape(old)}"'
        text, count = re.subn(pattern, rf'\g<1>{v}"', text)
        require(count == 1, f"Could not update {name}")
    MANIFEST.write_text(text)
    # Let Cargo refresh the workspace entries without upgrading unrelated packages.
    subprocess.run(["cargo", "tree", "--workspace", "--depth", "0"], check=True)
    check()


def fetch(url):
    request = Request(url, headers={"User-Agent": "cie-rs release (github.com/zyphelabs/cie-rs)"})
    with urlopen(request, timeout=30) as response:
        return response.read()


def pending(name, v, commit):
    """Only an absent version may be uploaded. Never mix commits after a partial release."""
    try:
        result = fetch(f"https://crates.io/api/v1/crates/{name}/{v}")
    except HTTPError as error:
        error.close()
        if error.code == 404:
            return True
        raise
    record = json.loads(result)["version"]
    require(record["num"] == v and not record["yanked"], f"Check {name} {v} on crates.io")
    archive = fetch(f"https://static.crates.io/crates/{name}/{name}-{v}.crate")
    require(hashlib.sha256(archive).hexdigest() == record["checksum"], f"Bad checksum for {name}")
    with tarfile.open(fileobj=io.BytesIO(archive), mode="r:gz") as package:
        info = json.load(package.extractfile(f"{name}-{v}/.cargo_vcs_info.json"))
    require(info["git"]["sha1"] == commit and not info["git"].get("dirty"),
            f"{name} {v} was published from another tree. Re-run the original release.")
    return False


def plan():
    v = check()
    require(not changesets(), "Pending changesets must be released via the release PR")
    commit = git("rev-parse", "HEAD")
    if git("tag", "--list", f"v{v}"):
        require(git("rev-list", "-1", f"v{v}") == commit, f"v{v} already points elsewhere")
    missing = [name for name in CRATES if pending(name, v, commit)]
    require(v != "0.1.0" or not missing, "Publish 0.1.0 manually first. See RELEASING.md")
    print("packages=" + " ".join(missing))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=["check", "prepare", "plan", "notes", "version"])
    parser.add_argument("--base")
    args = parser.parse_args()
    if args.command == "check":
        check(args.base)
    elif args.command == "prepare":
        prepare()
    elif args.command == "plan":
        plan()
    elif args.command == "notes":
        print(notes(version()))
    else:
        print(version())

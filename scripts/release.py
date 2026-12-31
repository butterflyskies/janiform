"""Publish a GitHub Release for the crate already published by release.yml."""

import hashlib
import io
import json
import os
from pathlib import Path
import re
import subprocess
import tarfile
import tempfile
import time
import urllib.request

REPO = "butterflyskies/janiform"


def notes_for(changelog, version):
    sections = re.split(r"^## ", changelog, flags=re.MULTILINE)[1:]
    notes = [s.partition("\n")[2].strip() for s in sections if s.partition("\n")[0] == version]
    if len(notes) != 1 or not notes[0]:
        raise ValueError(f"Expected one nonempty ## {version} changelog section")
    if len(notes[0]) > 125_000:
        raise ValueError("GitHub Release notes exceed 125,000 characters")
    return notes[0]


def fetch(url):
    with urllib.request.urlopen(url, timeout=20) as response:
        return response.read()


def registry_files(version, commit):
    """Wait for the index and download to propagate, not for mismatches to go away."""
    name = f"janiform-{version}.crate"
    for attempt in range(6):
        try:
            index = fetch("https://index.crates.io/ja/ni/janiform")
            row = next((r for r in map(json.loads, index.splitlines()) if r["vers"] == version), None)
            if row is not None:
                if row["yanked"]:
                    raise ValueError("Version is yanked on crates.io")
                crate = fetch(f"https://static.crates.io/crates/janiform/{name}")
                break
        except OSError:
            if attempt == 5:
                raise
        if attempt < 5:
            time.sleep(10)
    else:
        raise ValueError("Version missing from the crates.io index")

    digest = hashlib.sha256(crate).hexdigest()
    if row["cksum"] != digest:
        raise ValueError("Crate differs from the crates.io index")
    with tarfile.open(fileobj=io.BytesIO(crate), mode="r:gz") as archive:
        info = json.load(archive.extractfile(f"janiform-{version}/.cargo_vcs_info.json"))
    if info["git"]["sha1"] != commit or info["git"].get("dirty"):
        raise ValueError("Packaged revision does not match the clean release commit")
    return {name: crate, name + ".sha256": f"{digest}  {name}\n".encode()}


def api(endpoint, *args, payload=None):
    command = ["gh", "api", f"repos/{REPO}/{endpoint}", *args]
    # Valid notes in UTF-8 can exceed the OS limit on a single argument.
    data = None
    if payload is not None:
        command.extend(["-X", "POST", "--input", "-"])
        data = json.dumps(payload, ensure_ascii=False).encode()
    return json.loads(subprocess.check_output(command, input=data))


def check_tag(tag, commit):
    if api(f"commits/refs/tags/{tag}")["sha"] != commit:
        raise ValueError("Release tag moved")


def release(tag, commit, notes, files):
    check_tag(tag, commit)
    # The release-by-tag endpoint omits drafts. Resume only a matching draft.
    pages = api("releases?per_page=100", "--paginate", "--slurp")
    matches = [r for page in pages for r in page if r["tag_name"] == tag]
    if not matches:
        matches.append(api("releases", payload={
            "tag_name": tag, "target_commitish": commit, "name": tag, "body": notes, "draft": True,
        }))
    if len(matches) != 1:
        raise ValueError("Multiple releases for this tag")
    current = matches[0]
    endpoint = f"releases/{current['id']}"
    expected = {name: "sha256:" + hashlib.sha256(data).hexdigest() for name, data in files.items()}

    def missing(r):
        # GitHub ignores target_commitish for existing tags. Check the tag itself.
        if (r["tag_name"] != tag or r["prerelease"]
                or r["name"] != tag or r["body"] != notes):
            raise ValueError("Existing release does not match the reviewed release")
        for asset in r["assets"]:
            name = asset["name"]
            if name not in expected or asset["state"] != "uploaded" or asset.get("digest") != expected[name]:
                raise ValueError("Existing asset does not match; refusing to replace it")
        return expected.keys() - {a["name"] for a in r["assets"]}

    absent = missing(current)
    if absent:
        if not current["draft"]:
            raise ValueError("Public release is incomplete")
        with tempfile.TemporaryDirectory() as tmp:
            for name in sorted(absent):
                path = Path(tmp) / name
                path.write_bytes(files[name])
                subprocess.run(["gh", "release", "upload", tag, str(path), "--repo", REPO], check=True)
        if missing(api(endpoint)):
            raise ValueError("Draft still missing assets")
    check_tag(tag, commit)
    if current["draft"]:
        # A late retry need not be the newest version. Let GitHub use date and SemVer.
        result = api(endpoint, "-X", "PATCH", "-F", "draft=false", "-f", "make_latest=legacy")
        if result["draft"] or missing(result):
            raise ValueError("Release publication did not finish")


if __name__ == "__main__":
    tag = os.environ["GITHUB_REF_NAME"]
    sha = os.environ["GITHUB_SHA"]
    notes = notes_for(Path("CHANGELOG.md").read_text(), tag[1:])
    release(tag, sha, notes, registry_files(tag[1:], sha))

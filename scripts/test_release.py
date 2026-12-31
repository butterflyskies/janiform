"""Offline checks for the GitHub Release job: python3 -B scripts/test_release.py."""

import hashlib
import io
import json
from pathlib import Path
import tarfile
import unittest
from unittest.mock import patch

import release

SHA = "a" * 40
TAG = "v1.2.3"


def archive(commit, **metadata):
    data = io.BytesIO()
    with tarfile.open(fileobj=data, mode="w:gz") as tar:
        info = tarfile.TarInfo("janiform-1.2.3/.cargo_vcs_info.json")
        body = json.dumps({"git": {"sha1": commit, **metadata}}).encode()
        info.size = len(body)
        tar.addfile(info, io.BytesIO(body))
    return data.getvalue()


def index(crate, yanked=False):
    return json.dumps({"vers": "1.2.3", "yanked": yanked, "cksum": hashlib.sha256(crate).hexdigest()}).encode()


def new_draft():
    return dict(id=42, tag_name=TAG, target_commitish="main", draft=True,
                prerelease=False, name=TAG, body="notes", assets=[])


class ReleaseTests(unittest.TestCase):
    def test_only_the_requested_version(self):
        source = "## Unreleased\nnext\n## 1.2.3\n### Added\nthis\n## 1.2.2\nold"
        self.assertEqual(release.notes_for(source, "1.2.3"), "### Added\nthis")
        for text in [source + "\n## 1.2.3\nrepeat", "## 1.2.3\n", "## 1.2.30\nother"]:
            with self.assertRaises(ValueError):
                release.notes_for(text, "1.2.3")

    def test_notes_limit_and_creation_over_stdin(self):
        notes = "界" * 125_000
        source = "## 1.2.3\n" + notes
        self.assertEqual(release.notes_for(source, "1.2.3"), notes)
        with self.assertRaisesRegex(ValueError, "125,000"):
            release.notes_for(source + "x", "1.2.3")

        # Stop at draft creation: the full release path is exercised below.
        with patch("release.subprocess.check_output", side_effect=[
            json.dumps({"sha": SHA}), "[[]]", OSError("stop at creation")
        ]) as gh, self.assertRaisesRegex(OSError, "stop at creation"):
            release.release(TAG, SHA, notes, {})
        self.assertEqual(gh.call_args.args[0], [
            "gh", "api", f"repos/{release.REPO}/releases", "-X", "POST", "--input", "-"
        ])
        self.assertEqual(json.loads(gh.call_args.kwargs["input"]), {
            "tag_name": TAG, "target_commitish": SHA, "name": TAG, "body": notes, "draft": True,
        })

    def test_waits_for_index_and_download(self):
        crate = archive(SHA)
        replies = [b"", index(crate), OSError(), index(crate), crate]
        with patch("release.fetch", side_effect=replies), patch("release.time.sleep"):
            files = release.registry_files("1.2.3", SHA)
        self.assertEqual(files["janiform-1.2.3.crate"], crate)
        self.assertEqual(files["janiform-1.2.3.crate.sha256"],
                         hashlib.sha256(crate).hexdigest().encode() + b"  janiform-1.2.3.crate\n")

    def test_yanked_version_stops_before_download(self):
        crate = archive(SHA)
        with patch("release.fetch", side_effect=[index(crate, yanked=True)]) as fetch:
            with self.assertRaisesRegex(ValueError, "yanked"):
                release.registry_files("1.2.3", SHA)
            fetch.assert_called_once()

    def test_digest_and_revision_are_independent(self):
        wrong = archive("b" * 40)
        for row, reason in [(index(b"other"), "index"), (index(wrong), "revision")]:
            with patch("release.fetch", side_effect=[row, wrong]), self.assertRaisesRegex(ValueError, reason):
                release.registry_files("1.2.3", SHA)

    def test_dirty_package_with_the_right_revision(self):
        dirty = archive(SHA, dirty=True)
        with patch("release.fetch", side_effect=[index(dirty), dirty]):
            with self.assertRaisesRegex(ValueError, "revision"):
                release.registry_files("1.2.3", SHA)

    def test_moved_tag_stops_before_any_release_call(self):
        with patch("release.api", return_value={"sha": "b" * 40}) as api:
            with self.assertRaisesRegex(ValueError, "tag moved"):
                release.release(TAG, SHA, "notes", {})
            api.assert_called_once_with("commits/refs/tags/" + TAG)

    def test_refuses_inconsistent_starting_states_before_writing(self):
        draft = new_draft()
        for pages, reason in [
            ([[draft], [draft]], "Multiple releases"),
            ([[dict(draft, draft=False)]], "Public release is incomplete"),
            ([[dict(draft, body="old")]], "does not match"),
            ([[dict(draft, name="wrong")]], "does not match"),
            ([[dict(draft, prerelease=True)]], "does not match"),
        ]:
            with self.subTest(pages=pages), patch("release.subprocess.run") as upload:
                with patch("release.api", side_effect=[{"sha": SHA}, pages]):
                    with self.assertRaisesRegex(ValueError, reason):
                        release.release(TAG, SHA, "notes", {"a.crate": b"package"})
                upload.assert_not_called()

    def test_missing_upload_stops_before_publication(self):
        draft = new_draft()
        with patch("release.api", side_effect=[{"sha": SHA}, [[draft]], draft]) as api:
            with patch("release.subprocess.run") as upload:
                with self.assertRaisesRegex(ValueError, "Draft still missing"):
                    release.release(TAG, SHA, "notes", {"a.crate": b"package"})
                upload.assert_called_once()
            api.assert_called_with("releases/42")

    def test_resume_without_replacement_or_early_publication(self):
        files = {"a.crate": b"package", "a.crate.sha256": b"checksum"}
        releases = []
        uploads = []
        move_after_upload = False

        def api(endpoint, *args, payload=None):
            if endpoint == "commits/refs/tags/" + TAG:
                return {"sha": "b" * 40 if move_after_upload and len(uploads) == 2 else SHA}
            if endpoint == "releases?per_page=100":
                return [[], releases]
            if endpoint == "releases":
                self.assertIs(payload["draft"], True)
                releases.append(new_draft())
            else:
                self.assertEqual(endpoint, "releases/42")
                if args:
                    self.assertEqual(args, ("-X", "PATCH", "-F", "draft=false", "-f", "make_latest=legacy"))
                    self.assertEqual(set(uploads), files.keys())
                    releases[0]["draft"] = False
            return releases[0]

        def upload(command, check):
            self.assertEqual(command[:4], ["gh", "release", "upload", TAG])
            path = Path(command[4])
            self.assertEqual(path.read_bytes(), files[path.name])
            if len(uploads) == 1 and interrupted:
                raise OSError("cut after one upload")
            uploads.append(path.name)
            digest = "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest()
            releases[0]["assets"].append(dict(name=path.name, digest=digest, state="uploaded"))

        with patch("release.api", api), patch("release.subprocess.run", upload):
            interrupted = True
            with self.assertRaises(OSError):
                release.release(TAG, SHA, "notes", files)
            self.assertTrue(releases[0]["draft"])
            with self.assertRaises(ValueError):
                release.release(TAG, SHA, "notes", {**files, "a.crate": b"other"})
            first = releases[0]["assets"][0]
            first["state"] = "starter"
            with self.assertRaisesRegex(ValueError, "Existing asset"):
                release.release(TAG, SHA, "notes", files)
            first["state"] = "uploaded"
            interrupted = False
            move_after_upload = True
            with self.assertRaisesRegex(ValueError, "tag moved"):
                release.release(TAG, SHA, "notes", files)
            self.assertTrue(releases[0]["draft"])
            move_after_upload = False
            release.release(TAG, SHA, "notes", files)
            release.release(TAG, SHA, "notes", files)
            self.assertFalse(releases[0]["draft"])
            self.assertEqual(uploads, sorted(files))


if __name__ == "__main__":
    unittest.main()

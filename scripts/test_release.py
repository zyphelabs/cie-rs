"""Offline regression tests for publishing and recovery. No registry credentials."""
from contextlib import redirect_stdout
import hashlib
import io
import json
import tarfile
import unittest
from unittest.mock import patch
from urllib.error import HTTPError

import release


def published(name, commit, *, yanked=False):
    data = json.dumps({"git": {"sha1": commit}}).encode()
    file = tarfile.TarInfo(f"{name}-0.2.0/.cargo_vcs_info.json")
    file.size = len(data)
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as archive:
        archive.addfile(file, io.BytesIO(data))
    raw = buf.getvalue()
    record = {"num": "0.2.0", "yanked": yanked, "checksum": hashlib.sha256(raw).hexdigest()}
    return [json.dumps({"version": record}), raw]


def unavailable(code):
    return HTTPError("https://crates.io", code, "", {}, io.BytesIO())


class ReleaseTest(unittest.TestCase):
    def plan(self, responses, version="0.2.0"):
        out = io.StringIO()
        with (
            patch.object(release, "check", return_value=version),
            patch.object(release, "changesets", return_value=[]),
            patch.object(release, "git", side_effect=["commit", ""]),
            patch.object(release, "fetch", side_effect=responses),
            redirect_stdout(out),
        ):
            release.plan()
        return out.getvalue().strip()

    def test_fresh_partial_and_finished_publications(self):
        for count in range(4):
            responses = []
            for name in release.CRATES[:count]:
                responses.extend(published(name, "commit"))
            responses.extend(unavailable(404) for _ in release.CRATES[count:])
            self.assertEqual(self.plan(responses), "packages=" + " ".join(release.CRATES[count:]))

    def test_initial_release_requires_manual_upload(self):
        with self.assertRaisesRegex(SystemExit, "manually"):
            self.plan([unavailable(404) for _ in release.CRATES], "0.1.0")

    def test_registry_errors_are_not_missing_versions(self):
        for status in (403, 429, 500):
            with self.assertRaises(HTTPError):
                self.plan([unavailable(status)])

    def test_conflicting_versions_stop_the_release(self):
        with self.assertRaisesRegex(SystemExit, "another tree"):
            self.plan(published("cie-mrz", "other"))
        with self.assertRaisesRegex(SystemExit, "Check cie-mrz"):
            self.plan(published("cie-mrz", "commit", yanked=True))
        record, raw = published("cie-mrz", "commit")
        with self.assertRaisesRegex(SystemExit, "checksum"):
            self.plan([record, raw + b"bad"])

    def test_tag_on_another_commit_is_never_reused(self):
        with (
            patch.object(release, "check", return_value="0.2.0"),
            patch.object(release, "changesets", return_value=[]),
            patch.object(release, "git", side_effect=["commit", "v0.2.0", "other"]),
            self.assertRaisesRegex(SystemExit, "already points elsewhere"),
        ):
            release.plan()

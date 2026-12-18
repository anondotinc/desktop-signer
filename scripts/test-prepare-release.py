"""Offline checks for the GitHub Actions preparation command."""
import hashlib
import io
import json
from pathlib import Path
import runpy
import tempfile
import unittest
import zipfile


release = runpy.run_path(str(Path(__file__).with_name("prepare-release.py")))
TAG = "v0.1.0"
COMMIT = "c" * 40
RUN = 12345


def bundle(name="SHA256SUMS"):
    data = io.BytesIO()
    with zipfile.ZipFile(data, "w") as archive:
        archive.writestr(name, b"fixture")
    return data.getvalue()


def artifact(name, data):
    return dict(name=name, id=42, expired=False, size_in_bytes=len(data),
                digest="sha256:" + hashlib.sha256(data).hexdigest(),
                workflow_run=dict(id=RUN, head_sha=COMMIT, repository_id=77, head_repository_id=77))


class Preparation(unittest.TestCase):
    def setUp(self):
        repo = dict(full_name=release["REPO"], id=77)
        self.job = dict(id=RUN, event="workflow_dispatch", path=release["WORKFLOW"], repository=repo,
                        head_repository=repo.copy(), head_sha=COMMIT, status="completed", conclusion="success")
        names = [f"signer-{TAG}"] + [f"signer-native-{job}" for job in release["JOBS"]]
        self.assets = [artifact(name, b"example") for name in names]

    def inventory(self):
        responses = {f"runs/{RUN}": self.job,
                     f"runs/{RUN}/artifacts?per_page=100": dict(total_count=4, artifacts=self.assets)}
        return release["inventory"](RUN, TAG, COMMIT, lambda path: json.dumps(responses[path]))

    def test_exact_run(self):
        self.assertEqual(set(self.inventory()), {a["name"] for a in self.assets})
        for key, value in [("event", "pull_request"), ("id", RUN + 1), ("path", "other.yml"),
                           ("head_repository", {"full_name": "fork/repo"}), ("head_sha", "d" * 40),
                           ("status", "queued"), ("conclusion", "failure")]:
            old = self.job[key]
            self.job[key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.inventory()
            self.job[key] = old

    def test_exact_inventory(self):
        for key, value in [("name", "extra"), ("expired", True), ("digest", None),
                           ("size_in_bytes", 0), ("id", -1)]:
            old = self.assets[0][key]
            self.assets[0][key] = value
            with self.subTest(key=key), self.assertRaises((ValueError, TypeError)):
                self.inventory()
            self.assets[0][key] = old
        self.assets[0]["workflow_run"]["head_sha"] = "e" * 40
        with self.assertRaises(ValueError):
            self.inventory()
        self.assets.pop(0)
        with self.assertRaises(ValueError):
            self.inventory()

    def test_extraction(self):
        with tempfile.TemporaryDirectory() as directory:
            dest = Path(directory)
            def fetch(data, response=None):
                release["download"](artifact("fixture", data), {"SHA256SUMS"}, dest,
                                    lambda path: response if response is not None else data)
            with self.assertRaises(ValueError):
                fetch(bundle(), b"wrong")
            for name in ["../unexpected", "nested/SHA256SUMS", "extra"]:
                with self.assertRaises(ValueError):
                    fetch(bundle(name))
            self.assertFalse(list(dest.iterdir()))
            fetch(bundle())
            self.assertEqual((dest / "SHA256SUMS").read_bytes(), b"fixture")
            with self.assertRaises(FileExistsError):
                fetch(bundle())

    def test_preserve_conflicts(self):
        with tempfile.TemporaryDirectory() as directory:
            dest, src = (Path(directory) / name for name in ("dest", "src"))
            src.mkdir()
            (src / "file").write_bytes(b"reviewed")
            self.assertFalse(release["matching"](dest, src))
            dest.mkdir()
            (dest / "file").write_bytes(b"reviewed")
            self.assertTrue(release["matching"](dest, src))
            (dest / "file").write_bytes(b"previous")
            with self.assertRaises(ValueError):
                release["matching"](dest, src)
            self.assertEqual((dest / "file").read_bytes(), b"previous")


if __name__ == "__main__":
    unittest.main()

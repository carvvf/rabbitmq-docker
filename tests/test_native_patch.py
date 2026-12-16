"""Reject unreviewed sources and partial or altered native patch inputs."""

import copy
import difflib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from tools import native_patch


class NativePatchTests(unittest.TestCase):
    def setUp(self):
        self.lock = json.loads(native_patch.LOCK.read_text())
        self.rabbitmq = {"version": self.lock["rabbitmq_version"],
                         "revision": self.lock["rabbitmq_revision"]}

    def test_only_stable_patches_at_or_above_baseline_can_enter_preparation(self):
        for version in ("4.4.0", "4.3.9", "4.5.0", "5.0.0", "4.4.2-rc.1", "4.4.2.1", "invalid"):
            with self.subTest(version=version), self.assertRaisesRegex(ValueError, "requires review"):
                native_patch.patch_input({**self.rabbitmq, "version": version})
        self.assertEqual(native_patch.patch_input(
            {"version": "4.4.2", "revision": "a" * 40}), self.lock)

    def test_baseline_retag_and_invalid_revision_require_review(self):
        for version, revision in ((self.rabbitmq["version"], "b" * 40), ("4.4.2", "invalid")):
            with self.subTest(version=version), self.assertRaisesRegex(ValueError, "requires review"):
                native_patch.patch_input({"version": version, "revision": revision})

    def test_changed_patch_is_rejected_before_source_download(self):
        with patch.object(Path, "read_bytes", return_value=b"altered"):
            with self.assertRaisesRegex(ValueError, "patch checksum mismatch"):
                native_patch.patch_input(self.rabbitmq)

    def test_changed_resolved_inputs_cannot_select_another_patch(self):
        resolved = copy.deepcopy(self.lock)
        resolved["result_sha256"] = "0" * 64
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaisesRegex(ValueError, "differs from resolved inputs"):
                native_patch.prepare_patch(
                    {"rabbitmq": self.rabbitmq, "native_patch": resolved}, directory,
                    lambda _: self.fail("No network access should occur"),
                )

    def test_corrupted_source_cannot_produce_a_build_input(self):
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaisesRegex(ValueError, "source checksum mismatch"):
                native_patch.prepare_patch(
                    {"rabbitmq": self.rabbitmq, "native_patch": self.lock}, directory,
                    lambda _: b"unverified source",
                )
            self.assertFalse((Path(directory) / "native-patch").exists())

    def fixture_patch(self, directory):
        root = Path(directory)
        (root / "patches").mkdir()
        before, after = b"first\nold\nlast\n", b"first\ncorrected\nlast\n"
        diff = "".join(difflib.unified_diff(
            before.decode().splitlines(True), after.decode().splitlines(True),
            fromfile="a/rabbit_stream_coordinator.erl", tofile="b/rabbit_stream_coordinator.erl",
        )).encode()
        (root / "patches/stream-monitor-refresh.patch").write_bytes(diff)
        sources = {"rabbit_stream_coordinator.erl": before, "rabbit_stream_coordinator.hrl": b"header\n"}
        headers = {"amqqueue.hrl": b"queue header\n", "amqqueue_v2.hrl": b"queue record\n"}
        lock = {**self.lock, "sources": {k: native_patch.sha256(v) for k, v in sources.items()},
                "headers": {k: native_patch.sha256(v) for k, v in headers.items()},
                "patch_sha256": native_patch.sha256(diff), "result_sha256": native_patch.sha256(after)}
        downloads = {**sources, **headers, "rabbitmq-components.mk": b"dep_ra = hex 3.2.0\n"}
        (root / "lock.json").write_text(json.dumps(lock))
        return root, downloads, lock, after

    def test_verified_patch_preserves_preimage_and_exact_result_provenance(self):
        with tempfile.TemporaryDirectory() as directory:
            root, sources, lock, expected = self.fixture_patch(directory)
            with patch.object(native_patch, "ROOT", root), patch.object(native_patch, "patch_input", return_value=lock):
                native_patch.prepare_patch(
                    {"rabbitmq": self.rabbitmq, "native_patch": lock}, root / "build",
                    lambda url: sources[url.rsplit("/", 1)[1]],
                )
            target = root / "build/native-patch"
            self.assertEqual((target / "rabbit_stream_coordinator.erl").read_bytes(), expected)
            self.assertEqual((target / "original/rabbit_stream_coordinator.erl").read_bytes(),
                             sources["rabbit_stream_coordinator.erl"])
            self.assertEqual(json.loads((target / "provenance.json").read_text()),
                             {**lock, "verified_release": self.rabbitmq})
            self.assertEqual((target / "amqqueue.hrl").read_bytes(), sources["amqqueue.hrl"])
            self.assertIn("amqqueue_v2.hrl", (target / "HEADER_SHA256SUMS").read_text())

    def test_new_patch_downloads_actual_revision_and_retains_reviewed_baseline(self):
        with tempfile.TemporaryDirectory() as directory:
            root, sources, lock, _ = self.fixture_patch(directory)
            release = {"version": "4.4.2", "revision": "a" * 40}
            urls = []

            def download(url):
                urls.append(url)
                return sources[url.rsplit("/", 1)[1]]

            with patch.object(native_patch, "ROOT", root), patch.object(native_patch, "LOCK", root / "lock.json"):
                native_patch.prepare_patch({"rabbitmq": release, "native_patch": lock}, root / "build", download)
            self.assertTrue(urls)
            self.assertTrue(all(f'/{release["revision"]}/' in url for url in urls))
            provenance = json.loads((root / "build/native-patch/provenance.json").read_text())
            self.assertEqual(provenance["verified_release"], release)
            self.assertEqual(provenance["rabbitmq_revision"], self.lock["rabbitmq_revision"])

    def test_changed_headers_or_ra_dependency_block_preparation(self):
        for name in ("amqqueue.hrl", "amqqueue_v2.hrl", "rabbitmq-components.mk"):
            with self.subTest(name=name), tempfile.TemporaryDirectory() as directory:
                root, sources, lock, _ = self.fixture_patch(directory)
                sources[name] = b"dep_ra = hex 3.3.0\n" if name.endswith(".mk") else b"changed\n"
                with patch.object(native_patch, "ROOT", root), patch.object(native_patch, "patch_input", return_value=lock):
                    with self.assertRaisesRegex(ValueError, "header checksum mismatch|requires review for this Ra"):
                        native_patch.prepare_patch(
                            {"rabbitmq": self.rabbitmq, "native_patch": lock}, root / "build",
                            lambda url: sources[url.rsplit("/", 1)[1]],
                        )
                self.assertFalse((root / "build/native-patch").exists())

    def test_missing_ambiguous_or_malformed_ra_declaration_blocks_preparation(self):
        for declaration in (b"", b"dep_ra = git changed\n",
                            b"dep_ra = hex 3.2.0\ndep_ra = hex 3.2.0\n"):
            with self.subTest(declaration=declaration), tempfile.TemporaryDirectory() as directory:
                root, sources, lock, _ = self.fixture_patch(directory)
                sources["rabbitmq-components.mk"] = declaration
                with patch.object(native_patch, "ROOT", root), patch.object(native_patch, "patch_input", return_value=lock):
                    with self.assertRaisesRegex(ValueError, "requires review for this Ra"):
                        native_patch.prepare_patch(
                            {"rabbitmq": self.rabbitmq, "native_patch": lock}, root / "build",
                            lambda url: sources[url.rsplit("/", 1)[1]],
                        )
                self.assertFalse((root / "build/native-patch").exists())

    def test_wrong_complete_result_hash_cannot_produce_a_build_input(self):
        with tempfile.TemporaryDirectory() as directory:
            root, sources, lock, _ = self.fixture_patch(directory)
            lock["result_sha256"] = "0" * 64
            with patch.object(native_patch, "ROOT", root), patch.object(native_patch, "patch_input", return_value=lock):
                with self.assertRaisesRegex(ValueError, "patched source checksum mismatch"):
                    native_patch.prepare_patch(
                        {"rabbitmq": self.rabbitmq, "native_patch": lock}, root / "build",
                        lambda url: sources[url.rsplit("/", 1)[1]],
                    )
            self.assertFalse((root / "build/native-patch").exists())

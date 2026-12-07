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

    def test_upstream_version_and_revision_both_require_review(self):
        for field in ("version", "revision"):
            component = {**self.rabbitmq, field: "unreviewed"}
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, "requires review"):
                native_patch.patch_input(component)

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
        lock = {**self.lock, "sources": {k: native_patch.sha256(v) for k, v in sources.items()},
                "patch_sha256": native_patch.sha256(diff), "result_sha256": native_patch.sha256(after)}
        return root, sources, lock, after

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
            self.assertEqual(json.loads((target / "provenance.json").read_text()), lock)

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

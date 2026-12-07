"""Prepare the explicitly reviewed native stream liveness correction."""

import hashlib
import json
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
LOCK = ROOT / "patches/stream-monitor-refresh.json"


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def patch_input(rabbitmq):
    """Fail closed when upstream moves beyond the reviewed source and state machine."""
    lock = json.loads(LOCK.read_text())
    if (rabbitmq["version"] != lock["rabbitmq_version"]
            or rabbitmq["revision"] != lock["rabbitmq_revision"]):
        raise ValueError("RabbitMQ native patch requires review for this upstream release")
    if sha256((ROOT / lock["patch"]).read_bytes()) != lock["patch_sha256"]:
        raise ValueError("RabbitMQ native patch checksum mismatch")
    return lock


def prepare_patch(inputs, directory, download):
    """Verify preimages, apply without fuzz, and verify the complete resulting module."""
    lock = patch_input(inputs["rabbitmq"])
    if inputs.get("native_patch") != lock:
        raise ValueError("RabbitMQ native patch differs from resolved inputs")
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    # A failed retry cannot leave a mixture of source generations in the build input.
    with tempfile.TemporaryDirectory(prefix=".native-source-", dir=directory) as temporary:
        work = Path(temporary)
        revision = lock["rabbitmq_revision"]
        for name, expected in lock["sources"].items():
            content = download(
                f"https://raw.githubusercontent.com/rabbitmq/rabbitmq-server/{revision}/deps/rabbit/src/{name}"
            )
            if sha256(content) != expected:
                raise ValueError(f"RabbitMQ native source checksum mismatch: {name}")
            (work / name).write_bytes(content)
        original = work / "original"
        original.mkdir()
        (original / "rabbit_stream_coordinator.erl").write_bytes(
            (work / "rabbit_stream_coordinator.erl").read_bytes()
        )
        subprocess.run(
            ["patch", "--batch", "--fuzz=0", "-p1", "-i", str(ROOT / lock["patch"])],
            cwd=work, check=True,
        )
        if sha256((work / "rabbit_stream_coordinator.erl").read_bytes()) != lock["result_sha256"]:
            raise ValueError("RabbitMQ patched source checksum mismatch")
        target = directory / "native-patch"
        target.mkdir(exist_ok=True)
        for name in lock["sources"]:
            (target / name).write_bytes((work / name).read_bytes())
        (target / "original").mkdir(exist_ok=True)
        (target / "original/rabbit_stream_coordinator.erl").write_bytes(
            (original / "rabbit_stream_coordinator.erl").read_bytes()
        )
        (target / "provenance.json").write_text(json.dumps(lock, indent=2) + "\n")
        (target / "SHA256SUMS").write_text("".join(
            f"{digest}  {name}\n" for name, digest in {
                "rabbit_stream_coordinator.erl": lock["result_sha256"],
                "rabbit_stream_coordinator.hrl": lock["sources"]["rabbit_stream_coordinator.hrl"],
                "original/rabbit_stream_coordinator.erl": lock["sources"]["rabbit_stream_coordinator.erl"],
            }.items()
        ))

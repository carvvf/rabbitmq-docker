"""Prepare the explicitly reviewed native stream liveness correction."""

import hashlib
import json
from pathlib import Path
import re
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
LOCK = ROOT / "patches/stream-monitor-refresh.json"


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def patch_input(rabbitmq):
    """Select the reviewed baseline; preparation must qualify the actual release."""
    lock = json.loads(LOCK.read_text())
    baseline = tuple(map(int, lock["rabbitmq_version"].split(".")))
    version = rabbitmq.get("version", "")
    revision = rabbitmq.get("revision", "")
    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", version):
        raise ValueError("RabbitMQ native patch requires review for this upstream release")
    selected = tuple(map(int, version.split(".")))
    if (selected[:2] != baseline[:2] or selected < baseline
            or not re.fullmatch(r"[0-9a-f]{40}", revision)
            or (selected == baseline and revision != lock["rabbitmq_revision"])):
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
        revision = inputs["rabbitmq"]["revision"]
        for name, expected in lock["sources"].items():
            content = download(
                f"https://raw.githubusercontent.com/rabbitmq/rabbitmq-server/{revision}/deps/rabbit/src/{name}"
            )
            if sha256(content) != expected:
                raise ValueError(f"RabbitMQ native source checksum mismatch: {name}")
            (work / name).write_bytes(content)
        for name, expected in lock["headers"].items():
            content = download(
                f"https://raw.githubusercontent.com/rabbitmq/rabbitmq-server/{revision}/deps/rabbit/include/{name}"
            )
            if sha256(content) != expected:
                raise ValueError(f"RabbitMQ native header checksum mismatch: {name}")
            (work / name).write_bytes(content)
        components = download(
            f"https://raw.githubusercontent.com/rabbitmq/rabbitmq-server/{revision}/rabbitmq-components.mk"
        ).decode("utf-8")
        if re.findall(r"^dep_ra[ \t]*=[ \t]*hex[ \t]+([^\s]+)[ \t]*$", components, re.M) != [lock["ra_version"]]:
            raise ValueError("RabbitMQ native patch requires review for this Ra dependency")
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
        for name in {**lock["sources"], **lock["headers"]}:
            (target / name).write_bytes((work / name).read_bytes())
        (target / "original").mkdir(exist_ok=True)
        (target / "original/rabbit_stream_coordinator.erl").write_bytes(
            (original / "rabbit_stream_coordinator.erl").read_bytes()
        )
        provenance = {**lock, "verified_release": {
            "version": inputs["rabbitmq"]["version"], "revision": revision,
        }}
        (target / "provenance.json").write_text(json.dumps(provenance, indent=2) + "\n")
        (target / "rabbitmq-components.mk").write_text(components)
        (target / "SHA256SUMS").write_text("".join(
            f"{digest}  {name}\n" for name, digest in {
                "rabbit_stream_coordinator.erl": lock["result_sha256"],
                "rabbit_stream_coordinator.hrl": lock["sources"]["rabbit_stream_coordinator.hrl"],
                "original/rabbit_stream_coordinator.erl": lock["sources"]["rabbit_stream_coordinator.erl"],
                **lock["headers"],
                "rabbitmq-components.mk": sha256(components.encode("utf-8")),
            }.items()
        ))
        (target / "HEADER_SHA256SUMS").write_text("".join(
            f"{digest}  {name}\n" for name, digest in lock["headers"].items()
        ))

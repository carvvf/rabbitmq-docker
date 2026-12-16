# Native stream monitor recovery

## Cause and bounded correction

RabbitMQ 4.4.1's stream coordinator can receive `nodeup` before a delayed stream
process `down` notification with reason `noconnection`. The latter transitions a
replica to `disconnected`. Re-registering an existing Ra machine node monitor
does not sample the current connection state, so the replica can remain parked
indefinitely even though the broker and coordinator voters are online.

The correction emits native Ra effects in order: remove the machine node monitor,
then register it again. Ra samples the current node state. A connected broker
causes native `nodeup`, which reissues the process monitor; a dead old PID then
reports `noproc` and follows ordinary replica recovery. An unavailable broker
remains subscribed for its later return. Other monitor components are preserved.
No queue is deleted, no stream replica is manually restarted, and no readiness
check or reset protection is disabled.

The user explicitly approved this packaging-policy exception on 2026-12-07.
Classification: **PARTIAL SOLUTION** for installed-suite recovery: full candidate
qualification and isolated three-broker acceptance pass, while publication and
the retained lab's exact interrupted VM-fault acceptance remain pending.

## Locked source and artifact provenance

`patches/stream-monitor-refresh.json` locks RabbitMQ 4.4.1 revision
`aa914c53d2f40f4be3d3a8738d0d5018ea1537e4`, original module and header hashes,
patch hash and complete patched module hash. This remains the manually reviewed
baseline, not a claim that later releases were manually reviewed. Stable patch
releases in the same minor line at or above the baseline may enter preparation;
a moved baseline tag, malformed revision, older release or different release line
requires manual review.

Preparation downloads from the actual resolved immutable RabbitMQ revision. It
requires identical module and local header hashes, identical `amqqueue.hrl` and
`amqqueue_v2.hrl` hashes (the module's RabbitMQ include closure), and the reviewed
Ra dependency version in `rabbitmq-components.mk`. It retains that dependency
declaration as evidence. Patch application without fuzz must produce the exact
approved result hash. Compilation checks the include headers from the installed,
signed release against the same hashes, and still checks actual Ra version 3.2.0
and coordinator machine version 9. Kernel headers come from the exact verified
OTP source used to build the runtime; OTP and OpenSSL remain within their reviewed
release lines and every candidate must pass the existing qualification gates.

The optional `headers` inventory extends the existing native-patch metadata.
`provenance.json` retains its existing baseline fields and adds `verified_release`
with the actual RabbitMQ version and revision. The enclosing input manifest stays
at schema 1 with tooling producer version 0.1.0; consumers must ignore additive
unknown metadata. No runtime protocol or persisted format changes. Older retained
artifacts remain readable; rebuilding uses the new header verification inventory.

Any mismatch or failed/missing evidence blocks the operation; there is no fallback
to the baseline release or to an unpatched image. Review and remove or refresh
the patch when upstream provides a correction. Unchanged checksums permit
qualification, never publication without its remaining gates.

The signed, checksum-verified official generic archive remains the runtime base.
Only `rabbit_stream_coordinator.beam` is replaced by normal Erlang compilation of
the verified patched source. Compilation uses the exact image OTP and its verified
source headers in a separate build stage. The runtime dependency lines, application
version, coordinator machine version 9, records, commands and persistent format
remain unchanged. Source, preimage and provenance are distributed under
`/usr/share/rabbitmq-build/native-patch/`; the original MPL notices and licenses
remain available. Native patch ID and checksum are image labels and the additive
`native_patch` inventory is included in the resolved input fingerprint.

## Qualification and consumption

1. System Python offline tests reject altered patches, sources, resolved inputs,
   changed headers/dependencies, baseline retags and releases outside the approved
   patch range before compilation. Provenance tests distinguish baseline from
   the actual verified release.
2. `bash tests/test-stream-recovery.sh IMAGE` compares original and corrected native
   state transitions, then exercises the installed Ra monitor API. It covers late
   notifications, ordinary ordering, duplicate events, dead PIDs, unavailable nodes,
   other monitor consumers and identical replicated state across the two binaries.
3. `python3 -m tools.pipeline check` builds once with SBOM/provenance, runs the CVE
   gate, native regression, verified TLS/runtime checks and consumer qualification.
   It does not publish. A Buildx builder supporting the OCI exporter is required.
4. Isolated three-broker reconnection, TLS/reset and mixed-binary rolling acceptance
   are mandatory before consuming this correction in a live cluster. State
   equality is necessary evidence, not proof of an entire rolling migration.
5. Publication uses the existing immutable custom-tag pipeline, followed by its
   registry rescan and promotion gate. No existing public custom tag is overwritten.
   Consumers must pin the qualified digest and use their normal journaled update
   path. Preserve the prior image, original data and installation records; an old
   image retains the original liveness defect and is not a data-loss remedy.

The diagnostic reader voluntarily releases quorum messages with `basic.nack` before
closing its channel, preserving RabbitMQ 4.4's default delivery limit. A separate
native contract checks that repeated voluntary releases do not count as failures,
whereas a pending channel close and `basic.reject` do, eventually enforcing the
default limit of 20. This avoids creating artificial consumer failures during
repeated durability checks; no poison protection is increased or disabled.

## Observed independent native limitation

Osiris 1.13.0's replica termination calls `gen_tcp:close` even for an SSL socket.
During TLS writer shutdown this produces an `inet:tcp_close` function-clause error.
The native logs retain it; it also occurs with the unmodified coordinator control
and is distinct from the missed-nodeup race and the diagnostic reader's delivery
limit. This correction changes neither Osiris nor its transport policy. Do not
claim that every backend defect has been resolved or suppress these diagnostics.
The [pinned termination implementation](https://github.com/rabbitmq/osiris/blob/v1.13.0/src/osiris_replica.erl)
still needs a separately reviewed transport-aware correction.

## Qualification observed on 2026-12-07

The complete `tools.pipeline check` run passed, without publication. It built the
OCI artifact with original SBOM/provenance, found no HIGH/CRITICAL vulnerabilities
in the Trivy inventory, and passed native regression, verified AMQPS persistence,
root/non-root runtime checks and the orchestrator consumer contract. System Python
offline validation passed 99 tests; renderer, ShellCheck, Hadolint and Actionlint
checks passed too.

The final isolated TLS cluster completed three successive original-to-corrected
coordinator updates, verified the corrected effects from every running broker,
and completed six alternating SIGKILL/return cycles. Every original broker returned
all 40 confirmed payloads per queue; new confirmations and full history were checked
through the surviving pair while the other broker stayed stopped. Original default
poison handling and native reset refusal passed. Fixture cleanup completed.
Evidence is in `build/rabbitmq-stream-test-bc6f4e4ee2f5/` and the pipeline's retained
scan/runtime/provenance files. These disposable fixtures do not update a retained
installation or establish new-machine custody.

## Primary sources

1. [RabbitMQ stream coordinator](https://github.com/rabbitmq/rabbitmq-server/blob/v4.4.1/deps/rabbit/src/rabbit_stream_coordinator.erl).
2. [Ra monitor registration](https://github.com/rabbitmq/ra/blob/v3.2.0/src/ra_monitors.erl).
3. [Ra effect execution](https://github.com/rabbitmq/ra/blob/v3.2.0/src/ra_server_proc.erl).

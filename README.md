# RabbitMQ custom image

> [!NOTE]
> **Written with AI assistance.** This document was generated with the help of an AI
> assistant and may contain inaccuracies. Verify anything critical against the source code.

This repository prepares a `linux/amd64` management image derived from the
official Docker Library RabbitMQ recipe. It compiles patched OpenSSL and
Erlang/OTP, installs the official RabbitMQ generic release, refreshes Ubuntu
packages, applies the explicitly reviewed native stream monitor correction, and
qualifies the image before publication to
`ghcr.io/carvvf/rabbitmq-docker`. This is an image-packaging repository with one
bounded native correction, described in [native stream recovery](docs/native-stream-recovery.md).
It is not a deployment tool. Implementation is not evidence of
a successful build, public GHCR access, or acceptance on a live cluster.

## Reviewed release policy

| Input | Automatic selection | Initial floor |
| --- | --- | --- |
| RabbitMQ | Stable releases of `RABBITMQ_SERIES` | `4.4.0` |
| OpenSSL | Stable releases of `OPENSSL_SERIES`, an LTS line | `3.5.9` |
| Erlang/OTP | Stable releases of `OTP_SERIES`, including four-part patches | `29.1.2` |
| Ubuntu | Current `ubuntu:26.04` digest | Same release only |
| rabbitmqadmin | Pinned official recipe | `2.35.0` |
| Trivy | Stable `0.76.x` container | `0.76.1` |

`RABBITMQ_SERIES`, `OPENSSL_SERIES` and `OTP_SERIES` in `tools/build_inputs.py`
are the only copies of the lines; a floor below a new line is still satisfied.
New release lines and recipe changes require review. The shared resolver
enumerates every upstream release page and selects numerically, excluding
drafts and prereleases. Archives and signatures require published SHA-256
metadata. The build retains upstream OpenSSL and RabbitMQ PGP verification;
OpenSSL keys are retrieved through `hkps://keyserver.ubuntu.com:443`, using
TLS and the upstream full signing-key fingerprint. OTP uses the archive
checksum, as in the official recipe. Any resolution,
checksum, signature, registry, or scanner error stops the operation.

The official management image digest of the RabbitMQ line
(`rabbitmq:<RABBITMQ_SERIES>-management`) is an additional rebuild signal,
not a runtime dependency or the only update source. Independent OpenSSL and
OTP resolution acquires patches without waiting for an official image rebuild.

`upstream.json` locks the Docker Library commit and each original file under
`vendor/docker-library-rabbitmq/`. The renderer produces the root Dockerfile
with checked substitutions. Its management stage extends the runtime just
compiled. The original snapshot is retained unchanged for review and attribution.

Ubuntu stages that install packages also upgrade installed packages.
`CACHEBUST`, unique to a build attempt, invalidates their cache even with an
unchanged base digest. Apt cannot update the privately compiled OpenSSL and
OTP copies under `/opt`; those updates require recompilation.

Every apt download goes through `scripts/retry.sh`, which the renderer mounts
for the command only: the index update (with `--error-on=any`, since apt only
warns about an unreachable source), the upgrade and each install are retried up
to five times, with pauses of 30, 60, 90 and 120 seconds, while a mirror is
mid-sync or the archive is unreachable for a few minutes. apt downloads every
package before it unpacks any, so a repeated command starts from a clean state;
a failure that outlasts every attempt still fails the build.

## Runtime and image identity

Preserved upstream behavior includes entrypoint, `rabbitmq-server` command,
UID/GID `999:999`, `/var/lib/rabbitmq` data volume, configuration conventions,
management and default Prometheus plugins, root startup with privilege drop,
and direct non-root startup. External read-only plugin configuration uses
`RABBITMQ_ENABLED_PLUGINS_FILE`.

Published tags are:

1. `<rabbitmq-version>-custom.<N>`, for example `4.4.0-custom.1`: immutable,
   allocated using all existing registry tag pages with collision checks.
2. `latest`: the most recently qualified image in the reviewed RabbitMQ line.

`org.opencontainers.image.version` identifies the custom rebuild;
`io.github.carvvf.rabbitmq-docker.rabbitmq.version` identifies RabbitMQ itself.
`org.opencontainers.image.created`, `title`, and `description` describe this
image and its build time, overriding the values inherited from the Ubuntu base
image. Other labels record component/repository revisions, recipe commit, input
fingerprint, and base/official digests. The full inventory is installed at
`/usr/share/rabbitmq-build/inputs.json`, with internal `schema_version: 1`
and tooling `producer_version: 0.1.0`, independently of RabbitMQ versions.

Retain versioned tags and digests for controlled deployments. Preserve data,
node identity, cookies and credentials. Image availability does not establish
cluster upgrade or rollback safety.

## Local preparation and checks

Requirements: system Python 3 with its standard library, Bash, Git, Docker
with Buildx and a running Linux daemon, OpenSSL CLI, GNU `patch` and `timeout`, and outbound HTTPS.
The GitHub CLI is optional when a token is supplied. API authentication uses `GH_TOKEN`, then
`GITHUB_TOKEN`, then an existing `gh` login for `github.com`. CLI credentials
are read once per process into memory and never printed or written to files.
The authorization header is sent only to `api.github.com`. Without credentials,
public resolution uses GitHub's smaller anonymous quota. Authenticate locally
with `gh auth login --hostname github.com` to avoid exhausting that quota on
repeated builds. Rate-limit errors report the authentication source and reset
time; they do not silently use stale inputs. No developer venv is needed.

Offline validation commands, from this repository:

```bash
/usr/bin/python3 -m unittest discover -s tests -p 'test_*.py'
/usr/bin/python3 -m tools.render_recipe --check
bash -n tests/test-image.sh tests/test-orchestrator-qualification.sh
bash -n tests/test-stream-recovery.sh scripts/compile-native-patch.sh
sh -n scripts/retry.sh
shellcheck tests/test-image.sh tests/test-orchestrator-qualification.sh scripts/trivy/resolve-version.sh scripts/retry.sh
shellcheck tests/test-stream-recovery.sh scripts/compile-native-patch.sh
hadolint Dockerfile
actionlint -shellcheck= -pyflakes=
```

Follow AGENTS.md: after edits, report commands, environment, and dependency
requirements before tests, and wait for the user's test request or readiness
confirmation. Do not change another project's venv or PYTHONPATH.

An intentional full local build, scan, and runtime qualification is:

```bash
/usr/bin/python3 -m tools.pipeline check
```

Select a Buildx builder with the OCI exporter. If the default Docker driver does
not provide it, create a dedicated builder once, then select it for each run:

```bash
docker buildx create --name rabbitmq-native-qualification --driver docker-container
BUILDX_BUILDER=rabbitmq-native-qualification /usr/bin/python3 -m tools.pipeline check
```

The disposable runtime client builds explicitly load their output into the Docker
daemon even when the parent pipeline uses this separate OCI builder.

It never publishes. It resolves inputs once, builds an OCI candidate with
SBOM/provenance, converts it for Trivy and Docker, and tests that same candidate.
Generated inputs, reports, and large archives remain in ignored `build/` and
`.cache/` until the operator removes them. To regenerate the Dockerfile after
a reviewed renderer change, use `/usr/bin/python3 -m tools.render_recipe`.

Runtime tests build a disposable `python:3.14-slim` client with hash-pinned
Pika `1.4.4`. This installs nothing in the broker or a developer environment.
Tests use an internal network, temporary volume and certificates, and no host
ports. They cover exact component versions, crypto linkage, diagnostics,
management authentication, verified TLS, AMQP publisher confirms, quorum-queue
persistence after restart, and non-root execution with all capabilities dropped
and management-only plugins mounted read-only. These are single-node image
checks, not cluster rollout acceptance.

Native correction qualification additionally runs
`bash tests/test-stream-recovery.sh rabbitmq-docker:candidate` and
`/usr/bin/python3 tests/stream_cluster.py rabbitmq-docker:candidate`.
The latter owns a disposable three-broker TLS cluster, compares original/corrected
binary coexistence during a rolling update, and verifies confirmed message histories
through repeated abrupt replica stops and returns. Its reports and native logs remain
under `build/rabbitmq-stream-test-*/`. It neither publishes nor changes a retained suite.

`tests/test-orchestrator-qualification.sh` then repeats the checks
`ragtime-rag-orch` runs before it deploys the broker, with its container
restrictions (no network, read-only root, no capabilities, 256 MiB, 128
processes): the release, OTP and OpenSSL lines and the source in the labels,
the `rabbitmq` user and group as `999:999`, the broker tools and entrypoint,
the rabbit application version, the OTP release and SSL application path the
suite records, and `openssl version`. A candidate the suite would refuse is not
published.

## CI and promotion

### VS Code tasks

The task picker follows the PostgreSQL/Qdrant repository layout:

1. `Docker: build and qualify local image` is the default build task. It runs
   `python3 -m tools.pipeline check`, including build, CVE scan, and runtime tests.
2. `Trivy: scan CVE` rescans the existing `build/candidate.tar` using the same
   scanner resolver and HIGH/CRITICAL gate as CI. It does not rebuild or publish.
3. `Test: all` is the default test task. It runs offline vulnerability-policy,
   resolver, OCI evidence and retention tests, recipe consistency,
   Dockerfile/shell/workflow lint, and RabbitMQ runtime tests in sequence.
   Runtime tests require the previously built `rabbitmq-docker:candidate` image
   and its matching `build/inputs.json`; this task does not build them implicitly.

Individual test and lint tasks are hidden from the main picker but remain
available as dependencies. Python tasks use `/usr/bin/python3` with its standard
library; lint tasks run Hadolint, ShellCheck, and Actionlint in Docker. No venv
update is required. Tasks run only when explicitly invoked and never publish.

### Workflow lifecycle

Pull requests run offline checks and candidate qualification without publishing.
`Build, scan and publish` handles pushes to `master` and manual publication.
`Active GHCR image status` runs daily at `23:47 UTC`
(00:47 CET / 01:47 CEST on the following day) with optional manual `force_rebuild`. It calls the reusable build workflow,
sharing its resolver, Trivy gate, runtime checks and promotion logic. Only trusted
`master` workflows in `carvvf/rabbitmq-docker` may publish. Publication and
retention jobs share one concurrency group without nested workflow locks.

Publication tag discovery uses GHCR's authenticated Distribution API, including
all tag pages. Only an explicit `404 NAME_UNKNOWN` on the first page is treated
as a new package. Authentication failures, denied access, and later-page errors
stop the run; repository code-write permissions are not used as a proxy for
package-write access. The workflow needs `contents: read` and `packages: write`.

New inputs, a file the build reads changed since the active image's commit
(anything but documentation, agent instructions, editor settings and the
Renovate configuration), official-image digest, missing active image,
HIGH/CRITICAL findings, or manual `force_rebuild` trigger a rebuild. A current
clean image completes successfully without rebuilding.

1. Resolve inputs once and scan the existing active image.
2. Build one OCI candidate with BuildKit SBOM and provenance; retain the original
   attestation statements as separate evidence.
3. Convert that candidate for Trivy and runtime qualification without rebuilding.
4. Reject HIGH/CRITICAL OS or library findings with a fixed version listed by
   Trivy, even when pins or compatibility prevent adopting the fix automatically.
   Findings without a listed fix allow publication with explanatory warnings.
5. Check collisions and publish the immutable tag from the original OCI archive.
6. Verify its `linux/amd64` platform and OCI index digest, and scan its immutable
   registry digest before promoting `latest` to that exact index.
7. Verify that `latest` references the same digest and report normal success.

Failures before promotion leave the previous `latest` intact. Failures after
writing `latest` may leave it advanced; verification reports that failure without
an unqualified automatic rollback. A rejected registry rescan may leave an
immutable tag present, but it does not promote it. There are no intentional
notification failures. Initial scans validate evidence without warnings before
remediation. Candidate and registry scans use the same gate, including manual
publication; a clean rebuild succeeds without residual vulnerability warnings.
Warnings identify the CVE, package, installed version, and target, with details
in the job summary and retained scan reports. Scanner failures and missing,
malformed, or incomplete reports remain errors. See the
[CI vulnerability publication policy](docs/ci-security-policy.md). Image deletion
is restricted to the retention workflow described below.

Registry operations are retried while GHCR fails transiently (a 5xx answer, a
broken connection, a failed command), as during the GHCR outage of 2026-12-02:
the tag and digest reads, the active image pull, the remote Trivy scans, the
login, the copies and the manifest reads of the verification and retention steps.
Each runs up to five times (`RETRY_ATTEMPTS`), with pauses of 30, 60, 90 and 120 seconds
(`RETRY_DELAY`), doubled for the login and the copies, so an outage of a few
minutes right after the immutable push no longer fails the run. A repeated scan
rewrites its report. `404 NAME_UNKNOWN`, authentication refusals and validation
failures are not retried, and a failure that outlasts every attempt still fails
the run.

Retention completes all manifest reads before planning deletions; exhausted retries
or invalid manifest data stop cleanup before any resource is deleted.

Input inventory, build metadata, SBOM, provenance, scan JSON, and runtime logs
are retained as CI artifacts for 14 days. Credentials and image archives are
excluded from artifact uploads.

### Dependency updates

`renovate.yml` runs Renovate weekly (Monday night, Europe/Rome) and on demand as
the `ragtime-renovate` GitHub App, whose client ID is the repository variable
`RENOVATE_APP_CLIENT_ID` and private key the secret `RENOVATE_APP_PRIVATE_KEY`.
A new RabbitMQ, Erlang/OTP or OpenSSL release line waits on the Dependency
Dashboard issue, each as an item of its own, and gets its own pull request only
once approved. Ticking a box on the Dependency Dashboard issue (an approval, a
retry) starts a run at once instead of at the weekly one; Renovate's own edits
of the issue start none. Merging one of Renovate's pull requests also starts a
run, so the dashboard and the next cumulative pull request follow the merge
instead of the weekly run. OpenSSL is offered only the lines endoflife.date
marks as LTS. A new RabbitMQ line also needs a new recipe snapshot: the
rendering stops until `vendor/` holds one for it. Every line change needs the
matching change in `ragtime-rag-orch`, which refuses the image until it accepts
the new line. New GitHub Actions versions and a new Trivy line go in one
cumulative pull request. Renovate leaves alone the Ubuntu base, the recipe
revision and its package steps, which come from the checksum-locked recipe.
Nothing is merged automatically. Pull requests validate `renovate.json5` with
the Renovate release `renovate.yml` runs.

### Retention cleanup

`Retention cleanup` runs every Monday at `00:07 UTC` (01:07 CET / 02:07 CEST)
and supports manual dispatch with `dry_run=true` to report without deleting.
It enumerates all package-version and workflow-run pages before planning:

1. Keep versions active within 60 days, `latest`, the ten newest custom releases,
   unknown tags, and versions with missing or invalid timestamps.
2. Recursively inspect retained OCI indexes and preserve every referenced runtime
   and attestation manifest, including untagged manifests for SBOM and provenance.
3. Delete only expired, unprotected package versions. Recheck each version before
   deletion and stop if metadata changed, before deleting dependent manifests.
4. Delete only completed workflow runs older than 60 days; exclude the current
   run and recheck status and timestamps before deletion.

The job shares the publication lock, requires `packages: write` and
`actions: write`, and fails on denied access or incomplete registry inspection.
The repository must have package administration access for package deletion;
public visibility alone does not grant that access. The plan and partial or final
result are uploaded as JSON evidence for 14 days. No credentials are included.
Cleanup does not execute locally through VS Code tasks. Scheduled workflows
become active after these files reach the repository default branch.

## Security coverage

The motivating advisory is [CVE-2026-109518](https://ubuntu.com/security/CVE-2026-109518),
fixed in Ubuntu 26.04 by `3.2.1ubuntu0.1`. Confirm built-package versions and
scan results: a rebuild alone does not prove remediation. APT is outside normal
AMQP processing, but package installation during build still affects exposure.

The runtime stage removes `/usr/bin/pebble`, an unused service manager inherited
from the Ubuntu base image outside dpkg's package inventory. APT upgrades cannot
patch its embedded Go standard library, which caused CVE-2026-97054 to remain
in a freshly rebuilt candidate. RabbitMQ starts through `docker-entrypoint.sh`
and `rabbitmq-server` without Pebble. Consumers must not rely on Pebble being
available in this image. Trivy continues to scan all detected OS and library
packages with the same publication gate.

Trivy scans OS and recognized language-library packages. Compiled OTP, private
OpenSSL, BEAM applications, Rust dependencies embedded in rabbitmqadmin, and
static components may not all be identified or matched against advisories.
SBOM and inventories improve evidence without guaranteeing coverage. A clean
report means no matching HIGH/CRITICAL findings for the detected inventory,
not that every dependency is vulnerability-free. Never hide findings or fabricate
package metadata to force a scanner result.

## First publication and integration

The GitHub repository is public; GHCR visibility is a separate setting. The
user reviews and commits the feature branch, pushes it, and controls integration
into `master`. After the first successful trusted CI run creates the package,
set it to public and verify anonymous registry access without mounted credentials:

```bash
docker run --rm quay.io/skopeo/stable:v1.22.3 inspect docker://ghcr.io/carvvf/rabbitmq-docker:latest
```

The image is published and anonymously pullable. The Ragtime suite deploys
`ghcr.io/carvvf/rabbitmq-docker:latest` and qualifies only images whose labels
report RabbitMQ `4.4.x`, Erlang/OTP `29.1.x`, and OpenSSL `3.5.x`. A change of any
of these release lines makes the suite refuse the image until `ragtime-rag-orch`
accepts the new line, so both changes are reviewed and released together. This
repository does not change the suite or clusters.

## License and third-party components

Repository content uses MIT; see LICENSE. Derived recipe and entrypoint content
retains Docker, Inc.'s original MIT notice under `vendor/`. Original additions
are attributed separately to carvvf; `upstream.json` records the source revision.

This does not relicense image components. `/licenses` retains OpenSSL and OTP
Apache-2.0 texts from their source archives, RabbitMQ MPL/Apache texts from its
resolved source commit, and rabbitmqadmin MIT/Apache texts from its pinned source
revision. Other dependencies retain upstream notices and licenses; review the
distributions and generated SBOM for the shipped set.

Primary references: [Docker Library recipe](https://github.com/docker-library/rabbitmq),
[Erlang compatibility](https://www.rabbitmq.com/docs/which-erlang),
[RabbitMQ upgrades](https://www.rabbitmq.com/docs/upgrade).

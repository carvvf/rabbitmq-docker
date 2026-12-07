#!/usr/bin/env bash
set -euo pipefail
image="${1:?Usage: test-stream-recovery.sh IMAGE}"
root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
docker run --rm --network none --read-only --memory 512m --cpus 1 --pids-limit 128 \
  --cap-drop ALL --security-opt no-new-privileges --tmpfs /work:rw,nosuid,nodev,size=16m \
  -e ERL_LIBS=/opt/rabbitmq/plugins -e ERL_FLAGS='+S 1:1' \
  -v "$root/tests/stream_recovery_regression.erl:/test/stream_recovery_regression.erl:ro" \
  --entrypoint bash "$image" -ec '
    erlc -Werror -I /usr/share/rabbitmq-build/native-patch/source -o /work /test/stream_recovery_regression.erl
    erl -noshell -pa /work -eval "ok = stream_recovery_regression:run(), halt()."
  '

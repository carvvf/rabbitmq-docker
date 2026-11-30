#!/usr/bin/env bash
set -euo pipefail

# Runs the qualification that ragtime-rag-orch performs before it deploys the broker image:
# the label identity check of src/ragtime_rag_orch/rabbitmq_image_identity.py and the native
# checks of NativeImageQualification.qualify_broker in native_image_qualification.py, with
# the same container restrictions, the same command and the same output rules. An image the
# suite would refuse then fails this repository's pipeline instead of an operator's setup or
# update, after it had already become `latest`. When either module changes, change this
# script with it.
#
# The suite reads the version from the org.opencontainers.image.version label of `latest`
# (`4.4.1-custom.9`). A check-mode candidate, which is never published, is labelled
# `4.4.1-check`; that suffix is accepted in place of `-custom.N` and nothing else changes.

image="${1:?Usage: test-orchestrator-qualification.sh IMAGE}"
# What the suite accepts as qualification output before it stops reading.
output_limit=65536
prefix="io.github.carvvf.rabbitmq-docker."

fail() {
  printf '%s\n' "[Orchestrator qualification] $1" >&2
  exit 1
}

label() {
  docker image inspect "${image}" --format "{{index .Config.Labels \"$1\"}}"
}

docker image inspect "${image}" >/dev/null 2>&1 || fail "Image not found: ${image}."

# The identity: release line, build suffix, platform and the labels that name the parts.
image_version="$(label org.opencontainers.image.version)"
if [[ ! "${image_version}" =~ ^(4\.4\.(0|[1-9][0-9]*))-(custom\.[1-9][0-9]*|check)$ ]]; then
  fail "org.opencontainers.image.version is '${image_version}'; the suite requires a RabbitMQ 4.4.x custom image."
fi
version="${BASH_REMATCH[1]}"
platform="$(docker image inspect "${image}" --format '{{.Os}}/{{.Architecture}}')"
[ "${platform}" = "linux/amd64" ] || fail "The image platform is ${platform}; the suite requires linux/amd64."
[ "$(label org.opencontainers.image.source)" = "https://github.com/carvvf/rabbitmq-docker" ] \
  || fail "org.opencontainers.image.source does not name this repository."
[ "$(label "${prefix}rabbitmq.version")" = "${version}" ] \
  || fail "${prefix}rabbitmq.version does not match ${version}."
otp_version="$(label "${prefix}otp.version")"
[[ "${otp_version}" =~ ^29\.1\.[0-9]+(\.[0-9]+)?$ ]] || fail "${prefix}otp.version is '${otp_version}'; the suite requires OTP 29.1.x."
openssl_version="$(label "${prefix}openssl.version")"
[[ "${openssl_version}" =~ ^3\.5\.[0-9]+$ ]] || fail "${prefix}openssl.version is '${openssl_version}'; the suite requires OpenSSL 3.5.x."

# The native checks, verbatim: the command expands inside the container, not here.
expression='ok=application:load(rabbit),{ok,R}=application:get_key(rabbit,vsn), {ok,V}=file:read_file(filename:join([code:root_dir(),"releases",erlang:system_info(otp_release),"OTP_VERSION"])), io:format("~s~n~s~n~s~n",[R,string:trim(binary_to_list(V)),code:lib_dir(ssl,ebin)]),halt().'
# shellcheck disable=SC2016
checks='test "$(id -u rabbitmq):$(id -g rabbitmq)" = 999:999; for tool in erl openssl timeout rabbitmq-server rabbitmqctl rabbitmq-diagnostics; do command -v "$tool" >/dev/null; done; test -x /usr/local/bin/docker-entrypoint.sh; erl +S 2:2 -noshell -noinput -pa /opt/rabbitmq/plugins/rabbit-*/ebin -eval '"'${expression}'"'; openssl version'

if ! output="$(timeout 300 docker run --rm \
  --network none \
  --read-only \
  --cap-drop=ALL \
  --security-opt=no-new-privileges \
  --pids-limit=128 \
  --memory=256m \
  --entrypoint=/bin/sh \
  "${image}" \
  -ec "${checks}")"; then
  fail "The native checks failed: rabbitmq must be uid/gid 999:999, the broker tools and the entrypoint must be installed, and the rabbit application must load."
fi
[ "${#output}" -le "${output_limit}" ] || fail "The native checks printed more than ${output_limit} characters."

mapfile -t lines <<<"${output}"
[ "${#lines[@]}" -eq 4 ] || fail "The native checks printed ${#lines[@]} lines, not 4: ${output}"
[ "${lines[0]}" = "${version}" ] || fail "The rabbit application reports ${lines[0]}, not ${version}."
[ "${lines[1]}" = "${otp_version}" ] || fail "OTP reports ${lines[1]}, not ${otp_version} from the label."
[[ "${lines[2]}" =~ ^/opt/erlang/lib/erlang/lib/ssl-[0-9]+(\.[0-9]+)+/ebin$ ]] \
  || fail "The ssl application is at ${lines[2]}, not under /opt/erlang/lib/erlang/lib."
[[ "${lines[3]}" =~ ^OpenSSL\ ${openssl_version//./\\.}([[:space:]]|$) ]] \
  || fail "openssl version reports '${lines[3]}', not OpenSSL ${openssl_version} from the label."

printf '%s\n' "[Orchestrator qualification] ${image} qualifies as RabbitMQ ${version}, OTP ${otp_version}, OpenSSL ${openssl_version} for ragtime-rag-orch."

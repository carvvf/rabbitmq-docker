#!/usr/bin/env bash
set -euo pipefail

source_dir="${1:?Verified native source directory is required}"
output_dir="${2:?Native compiler output directory is required}"
cd "$source_dir"
sha256sum --check --strict SHA256SUMS
export ERL_LIBS=/opt/rabbitmq/plugins
export ERL_FLAGS='+S 1:1'
mkdir -p "$output_dir/original" "$output_dir/patched"
include_dir="/opt/rabbitmq/plugins/rabbit-${RABBITMQ_VERSION}/include"
erlc +debug_info +deterministic -Werror -I "$source_dir" -I "$include_dir" \
  -o "$output_dir/original" original/rabbit_stream_coordinator.erl
erlc +debug_info +deterministic -Werror -I "$source_dir" -I "$include_dir" \
  -o "$output_dir/patched" rabbit_stream_coordinator.erl
erl -noshell -pa "$output_dir/patched" -eval '
  ok = application:load(ra),
  {ok,"3.2.0"} = application:get_key(ra, vsn),
  9 = rabbit_stream_coordinator:version(),
  halt().'

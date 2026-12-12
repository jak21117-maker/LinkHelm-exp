#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
cxx=${CXX:-g++}
flags=(-std=c++17 -O2 -Wall -Wextra -Werror -pthread -fno-exceptions -fno-rtti -Isrc)
"$cxx" "${flags[@]}" tests/coord_test.cpp -o "$tmp/coord_test"
"$tmp/coord_test"
"$cxx" "${flags[@]}" tests/tcp_io_lane_test.cpp -o "$tmp/tcp_io_lane_test"
"$tmp/tcp_io_lane_test"
"$cxx" "${flags[@]}" tests/tcp_io_pool_test.cpp -o "$tmp/tcp_io_pool_test"
"$tmp/tcp_io_pool_test"
"$cxx" "${flags[@]}" tests/deadline_recv_test.cpp -o "$tmp/deadline_recv_test"
"$tmp/deadline_recv_test"
"$cxx" "${flags[@]}" tests/cancel_io_test.cpp -o "$tmp/cancel_io_test"
"$tmp/cancel_io_test"
"$cxx" "${flags[@]}" tests/poll_event_test.cpp -o "$tmp/poll_event_test"
"$tmp/poll_event_test"
"$cxx" "${flags[@]}" tests/event_groups_test.cpp -o "$tmp/event_groups_test"
"$tmp/event_groups_test"
bash tests/host_jvm/run.sh

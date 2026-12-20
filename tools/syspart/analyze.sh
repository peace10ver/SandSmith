#!/bin/sh
# Print the syscalls statically reachable from a server's serving-phase function.
# Usage: tools/syspart/analyze.sh BINARY SERVING_FUNCTION [IMAGE]
#   e.g. tools/syspart/analyze.sh ./redis-server aeMain > redis-syspart.txt
set -eu
if [ $# -lt 2 ]; then
    sed -n '2,4p' "$0" >&2
    exit 2
fi
binary=$(realpath "$1")
image=${3:-sandsmith-syspart:1}
exec docker run --rm --mount "type=bind,source=$binary,target=/target/bin,readonly" \
    "$image" -p /target/bin -i -s main -a "7,$2"

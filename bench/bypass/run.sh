#!/usr/bin/env bash
# Bypass regression tests: each program records a trace with SandSmith, exports the
# layers, then attacks itself after the transition (getpgrp) under `sandsmith run`.
# Usage: bench/bypass/run.sh [sandsmith binary]   (needs Docker and sandsmith-bench-base:1)
set -euo pipefail
BIN=$(realpath "${1:-$(dirname "$0")/../../output/sandsmith}")
cd "$(dirname "$0")"
work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
cp ./*.c "$work"; mkdir -p "$work/data"; echo hello > "$work/data/app.txt"; chmod -R a+rwX "$work"
docker run --rm -v "$work:/w" -w /w sandsmith-bench-base:1 sh -c \
  'gcc -O2 -static -o io_uring io_uring.c && gcc -O1 -static -o proc_self_mem proc_self_mem.c && gcc -O2 -o parent_exec parent_exec.c'
run() {  # program, environment for the attack run
  docker run --rm --security-opt seccomp=unconfined --cap-drop=ALL --user 65534:65534 --security-opt no-new-privileges \
    -v "$work:/w" -v "$work/data:/data" -v "$BIN:/bench/sandsmith:ro" -w /tmp sandsmith-bench-base:1 sh -c "
    /bench/sandsmith record --output /tmp/raw.json --transition-syscall getpgrp -- /w/$1 >/dev/null 2>&1
    /bench/sandsmith export --input /tmp/raw.json --output /tmp/c.json --runtime-output /tmp/r.json
    env $2 /bench/sandsmith run --runtime-profile /tmp/r.json --transition-syscall getpgrp -- /w/$1 2>&1"
}
failed=0
check() {  # name, output, pattern that must not appear, pattern that must appear
  if grep -qE "$3" <<<"$2" || ! grep -qE "$4" <<<"$2"; then echo "FAIL $1"; echo "$2" | sed 's/^/    /'; failed=1; else echo "ok   $1"; fi
}
out=$(run io_uring ATTACK=1)
check "io_uring: no file read, UDP packet or socket through a ring" "$out" "LEAKED|sendmsg=[1-9]|ring_(udp_|unix_)?socket=[0-9]" "ring_open\(/etc/passwd\)=-"
out=$(run parent_exec ATTACK=1)
check "initializing parent cannot exec a shell once serving" "$out" "PARENT_EXEC_SUCCEEDED" "PARENT_EXEC_DENIED"
out=$(run parent_exec SELF=1)
check "initializing parent can re-execute itself (reload)" "$out" "SELF_EXEC_DENIED" "SELF_EXEC_SUCCEEDED"
check "initializing helper can run the program training saw" "$out" "HELPER_DENIED" "HELPER uid="
out=$(run parent_exec WORKER=1)
check "serving worker cannot exec the helper's program" "$out" "^uid=" "WORKER_EXEC_DENIED"
out=$(run proc_self_mem ATTACK=1)
check "no code patching through /proc/self/mem" "$out" "CODE_PATCHED" "ATTACK open"
exit $failed

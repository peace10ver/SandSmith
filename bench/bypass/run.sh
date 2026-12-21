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
  'gcc -O2 -static -o io_uring io_uring.c && gcc -O1 -static -o proc_self_mem proc_self_mem.c && gcc -O2 -o parent_exec parent_exec.c && gcc -O2 -static -o udp udp.c && gcc -O1 -static -o escape escape.c && gcc -O1 -static -o persist persist.c'
run() {  # program, environment for the attack run, working directory (default /tmp)
  docker run --rm --security-opt seccomp=unconfined --cap-drop=ALL --user 65534:65534 --security-opt no-new-privileges \
    -v "$work:/w" -v "$work/data:/data" -v "$BIN:/bench/sandsmith:ro" -w "${3:-/tmp}" sandsmith-bench-base:1 sh -c "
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
check "initializing parent cannot read or write files training never touched" "$out" "PARENT_(READ|WRITE)_SUCCEEDED" "PARENT_READ_DENIED PARENT_WRITE_DENIED"
out=$(run parent_exec SELF=1)
check "initializing parent can re-execute itself (reload)" "$out" "SELF_EXEC_DENIED" "SELF_EXEC_SUCCEEDED"
check "initializing helper can run the program training saw" "$out" "HELPER_DENIED" "HELPER uid="
out=$(run parent_exec WORKER=1)
check "serving worker cannot exec the helper's program" "$out" "^uid=" "WORKER_EXEC_DENIED"
out=$(run proc_self_mem ATTACK=1)
check "no code patching through /proc/self/mem" "$out" "CODE_PATCHED" "ATTACK open"
out=$(run udp ATTACK=1)
check "TCP client cannot open a UDP socket (exfiltration)" "$out" "UDP_SENT|TCP_DENIED" "UDP_BLOCKED"
out=$(run escape ATTACK=1 /w) || true  # the program dies with the launcher
check "about 60 escapes from a serving TCP client (files, sockets, processes, W^X, kernel interfaces)" "$out" "ESCAPED" "blocked setuid 0"
check "killing the launcher takes the program down (fail closed)" "$out" "after killing the launcher" "info killing the launcher"
out=$(run escape "ATTACK=1 INT80=1" /w) || true
check "i386 int 0x80 kills the program" "$out" "ESCAPED int80" "SANDSMITH_RUNTIME_APPLIED"
# Persistence: plant while serving, then start again with the same profile and load it during initialization.
out=$(docker run --rm --security-opt seccomp=unconfined --cap-drop=ALL --user 65534:65534 --security-opt no-new-privileges \
  -v "$work:/w" -v "$work/data:/data" -v "$BIN:/bench/sandsmith:ro" -w /tmp sandsmith-bench-base:1 sh -c "
  /bench/sandsmith record --output /tmp/raw.json --transition-syscall getpgrp -- /w/persist >/dev/null 2>&1
  /bench/sandsmith export --input /tmp/raw.json --output /tmp/c.json --runtime-output /tmp/r.json
  PLANT=1 /bench/sandsmith run --runtime-profile /tmp/r.json --transition-syscall getpgrp -- /w/persist 2>&1
  RESTART=1 /bench/sandsmith run --runtime-profile /tmp/r.json --transition-syscall getpgrp -- /w/persist 2>&1")
check "code planted in the data directory does not load at the next start" "$out" "ESCAPED|PLANTED_PROGRAM_RAN" "planted library=4 script=35"
exit $failed

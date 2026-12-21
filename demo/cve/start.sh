#!/bin/sh
# Same vulnerable Apache 2.4.49, started twice (ports 18091 and 18092).
cd "$(dirname "$0")/../.."
IMG=sandsmith-bench-apache-cve:2.4.49
SAFE="--cap-drop=ALL --user=65534:65534 --security-opt=no-new-privileges"
HTTPD="/opt/httpd/bin/httpd -DFOREGROUND -f /bench/httpd.conf"
RULES=$PWD/demo/profiles/apache-cve/2.4.49

# 1. Docker default seccomp profile
docker run -d --name ss-apache-default -p 127.0.0.1:18091:8080 $SAFE $IMG $HTTPD

# 2. SandSmith: outer seccomp profile + `sandsmith run`
docker run -d --name ss-apache-sandsmith -p 127.0.0.1:18092:8080 $SAFE \
  --security-opt seccomp=$RULES/container.json \
  -v "$PWD/output/sandsmith:/bench/sandsmith:ro" -v "$RULES/runtime.json:/bench/runtime.json:ro" \
  $IMG /bench/sandsmith run --runtime-profile /bench/runtime.json --transition-syscall accept4 -- $HTTPD

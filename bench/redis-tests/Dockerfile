# Redis's own test suite (tests/ and the client binaries), run with --host/--port
# against a server the benchmark starts under each confinement method.
FROM sandsmith-bench-base:1
ARG VERSION=6.0.20
RUN apt-get update && apt-get install -y --no-install-recommends tcl && rm -rf /var/lib/apt/lists/*
RUN curl -fsSL https://download.redis.io/releases/redis-${VERSION}.tar.gz | tar xz \
    && mv redis-${VERSION} /redis && make -C /redis -j4 MALLOC=libc CFLAGS="-fcommon"
WORKDIR /redis
# 5.0's harness overrides --port for its test client even with --host (fixed in 6.0).
RUN sed -i 's/--client $port --port $start_port &\]/--client $port --port [expr {$::external ? $::port : $start_port}] \&]/' tests/test_helper.tcl

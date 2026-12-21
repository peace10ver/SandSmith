# Ubuntu 20.04's original redis-server 5:5.0.7-2: CVE-2022-0543 (Lua sandbox escape via package.loadlib).
FROM sandsmith-bench-base:1 AS bench
FROM ubuntu:20.04
ARG VERSION=5.0.7-2
RUN apt-get update && apt-get install -y --no-install-recommends \
        redis-server=5:${VERSION} redis-tools=5:${VERSION} \
    && rm -rf /var/lib/apt/lists/*
COPY --from=bench /bench /bench
WORKDIR /tmp

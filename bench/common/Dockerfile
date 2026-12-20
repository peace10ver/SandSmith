FROM debian:12.9-slim
RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates curl build-essential pkg-config xz-utils strace \
    libpcre3-dev zlib1g-dev libevent-dev libssl-dev \
    && rm -rf /var/lib/apt/lists/*
COPY probes/ /build/probes/
COPY bench/common/probe_wrapper.c /build/probe_wrapper.c
RUN mkdir -p /bench/probes && for name in execve ptrace network unix_socket mount; do \
    gcc -O2 -Dmain=probe_main -c /build/probes/probe_${name}.c -o /tmp/probe.o && \
    gcc -O2 -static /build/probe_wrapper.c /tmp/probe.o \
        -Wl,--wrap=mount,--wrap=connect -o /bench/probes/probe_${name} || exit 1; \
    done && rm -rf /build /tmp/probe.o
COPY bench/common/www/ /bench/www/
WORKDIR /tmp

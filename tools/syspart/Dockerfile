# SysPart (CCS 2023) static syscall analysis, built from pinned upstream sources.
# BASE must provide the same shared libraries the analyzed binary runs with,
# because SysPart also walks libc and every other dependency.
ARG BASE=sandsmith-bench-base:1
FROM ${BASE}
ARG SYSPART_COMMIT=949e3339023dca94cfd2e67beefe409187e5da81
ARG EGALITO_COMMIT=2b61af0d5cd1e8cc194d2bb54575abf38aeec4b6
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates git make g++ \
    libreadline-dev gdb lsb-release unzip libc6-dbg libunwind-dev python3 && rm -rf /var/lib/apt/lists/*
# Egalito's submodules use SSH URLs; fetch them over HTTPS instead.
RUN git config --global url."https://gitlab.com/".insteadOf "git@gitlab.com:" && \
    git config --global url."https://github.com/".insteadOf "git@github.com:" && \
    git clone https://github.com/stevens-s3lab/egalito.git /opt/egalito && \
    cd /opt/egalito && git checkout -q ${EGALITO_COMMIT} && git submodule update --init --recursive
RUN cd /opt/egalito && USE_LOADER=0 make -j"$(nproc)"
RUN git clone https://github.com/vidyalakshmir/SysPartCode.git /syspart && \
    cd /syspart && git checkout -q ${SYSPART_COMMIT} && \
    # Upstream sizes its syscall set for x86-64 numbers < 350; glibc >= 2.34 uses clone3 (435).
    sed -i 's/bitset<350>/bitset<512>/g; s/(350,/(512,/g; s/i<350;/i<512;/g' \
        analysis/app/src/syspart.cpp analysis/app/src/syspart.h && \
    rm -rf analysis/tools/egalito && ln -s /opt/egalito analysis/tools/egalito && \
    cd analysis/app && make
WORKDIR /syspart/analysis/app
ENTRYPOINT ["./syspart"]

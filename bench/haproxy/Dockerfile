FROM sandsmith-bench-base:1
ARG VERSION=2.9.0
RUN set -eu; \
    case "$VERSION" in \
        2.9.0) commit=fddb8c13b6811b3b34eba0ad58d1f5fd5a3c7f60; sha=0e97eca9d32ef1ecb9db15f30b98d6f3235f2c5e5ee5d6d7d0b247905529d79f ;; \
        3.0.0) commit=5590ada4731a1f75004675680b4bdca61fa4c507; sha=1c8ea97cdca959865427e91aace3fdd41bafb6ff771723a9e5c4be567fe3c5d8 ;; \
        *) echo "Unsupported HAProxy version: $VERSION" >&2; exit 1 ;; \
    esac; \
    curl -fsSL "https://codeload.github.com/haproxy/haproxy/tar.gz/$commit" -o source.tar.gz; \
    echo "$sha  source.tar.gz" | sha256sum -c -; \
    mkdir source; tar xzf source.tar.gz -C source --strip-components=1; \
    make -C source -j2 TARGET=linux-glibc USE_OPENSSL=1 USE_PCRE=1 USE_ZLIB=1 DEBUG_CFLAGS=-g; \
    install -m 755 source/haproxy /usr/local/sbin/haproxy; \
    rm -rf source source.tar.gz
COPY bench/haproxy/haproxy.cfg /bench/haproxy.cfg

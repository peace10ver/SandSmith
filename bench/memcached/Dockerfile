FROM sandsmith-bench-base:1
ARG VERSION=1.5.21
RUN curl -fsSL https://memcached.org/files/memcached-${VERSION}.tar.gz | tar xz \
    && cd memcached-${VERSION} && ./configure CFLAGS="-O2 -g -fcommon -Wno-error=deprecated-declarations -Wno-error=array-bounds" \
    && make -j2 && make install && cd /tmp && rm -rf memcached-${VERSION}

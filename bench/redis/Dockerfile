FROM sandsmith-bench-base:1
ARG VERSION=5.0.7
RUN curl -fsSL https://download.redis.io/releases/redis-${VERSION}.tar.gz | tar xz \
    && cd redis-${VERSION} \
    && make -j2 MALLOC=libc CFLAGS="-g -fcommon" redis-server \
    && cp src/redis-server /usr/local/bin/ && cd /tmp && rm -rf redis-${VERSION}

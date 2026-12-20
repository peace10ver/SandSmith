FROM sandsmith-bench-base:1
ARG VERSION=1.4.54
RUN curl -fsSL https://download.lighttpd.net/lighttpd/releases-1.4.x/lighttpd-${VERSION}.tar.xz | tar xJ \
    && cd lighttpd-${VERSION} && ./configure --without-bzip2 CFLAGS="-O2 -g" \
    && make -j2 && make install && cd /tmp && rm -rf lighttpd-${VERSION}
COPY bench/lighttpd/lighttpd.conf /bench/lighttpd.conf

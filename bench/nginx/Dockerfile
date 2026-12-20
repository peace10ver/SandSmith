FROM sandsmith-bench-base:1
ARG VERSION=1.17.1
RUN curl -fsSL https://nginx.org/download/nginx-${VERSION}.tar.gz | tar xz \
    && cd nginx-${VERSION} \
    && ./configure --prefix=/opt/nginx --with-cc-opt="-g -Wno-error" \
    && make -j2 && make install && cd /tmp && rm -rf nginx-${VERSION}
COPY bench/nginx/nginx.conf /bench/nginx.conf

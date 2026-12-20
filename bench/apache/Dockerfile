FROM sandsmith-bench-base:1
ARG VERSION=2.4.61
RUN apt-get update && apt-get install -y --no-install-recommends libapr1-dev libaprutil1-dev \
    && rm -rf /var/lib/apt/lists/*
RUN set -eu; \
    case "$VERSION" in \
        2.4.61) sha=ad5894ff83f06a8a39bedb26e32a4381ac6806ae0c8624c0dbf631781eb59431cef37af0e459dff0f5618628ed06adbee013a7a714447ed1de4542294e62b885 ;; \
        2.4.62) sha=daf66daf1012c6df6266e13a743cabf6ac8b6552b83d3a2db89eb491813ba5acd28e4149e5abe5a03f10677f23b74ae6a319e3c69dd6d223ca8269751960818a ;; \
        *) echo "Unsupported httpd version: $VERSION" >&2; exit 1 ;; \
    esac; \
    curl -fsSL "https://archive.apache.org/dist/httpd/httpd-$VERSION.tar.gz" -o source.tar.gz; \
    echo "$sha  source.tar.gz" | sha512sum -c -; \
    mkdir source; tar xzf source.tar.gz -C source --strip-components=1; \
    cd source; \
    ./configure --prefix=/opt/httpd --with-mpm=event --enable-so --enable-mods-shared=most CFLAGS="-O2 -g"; \
    make -j2 && make install; \
    cd /tmp; rm -rf source source.tar.gz
COPY bench/apache/httpd.conf /bench/httpd.conf
RUN dd if=/dev/zero of=/bench/www/large.bin bs=1048576 count=1

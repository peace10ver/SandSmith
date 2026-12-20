# Apache httpd 2.4.49 / 2.4.50: CVE-2021-41773 / CVE-2021-42013 (path traversal, RCE with mod_cgid).
FROM sandsmith-bench-base:1
ARG VERSION=2.4.49
RUN apt-get update && apt-get install -y --no-install-recommends libapr1-dev libaprutil1-dev \
    && rm -rf /var/lib/apt/lists/*
RUN set -eu; \
    case "$VERSION" in \
        2.4.49) sha=8efa12f239e1075c0eb8634dde5fa12e73b766a6a8f17882d6bedab8be3e02a1a15be8288413bb6da5be34e58a6e239342cdcb59ebe2d8d88ea4712028b03e5f ;; \
        2.4.50) sha=3b5e06d8428f14bae8173dbb27921496831c7c14c31850d2df0c0d6f69e931bbf0e4e71c6a250b4f5c0d646d1b7da813bbe61711f8a79ab5f80d39dfd176f57c ;; \
        *) echo "Unsupported httpd version: $VERSION" >&2; exit 1 ;; \
    esac; \
    curl -fsSL "https://archive.apache.org/dist/httpd/httpd-$VERSION.tar.gz" -o source.tar.gz; \
    echo "$sha  source.tar.gz" | sha512sum -c -; \
    mkdir source; tar xzf source.tar.gz -C source --strip-components=1; \
    cd source; \
    ./configure --prefix=/opt/httpd --with-mpm=event --enable-so --enable-mods-shared=most CFLAGS="-O2 -g"; \
    make -j2 && make install; \
    cd /tmp; rm -rf source source.tar.gz
COPY bench/apache-cve/httpd.conf /bench/httpd.conf
RUN dd if=/dev/zero of=/bench/www/large.bin bs=1048576 count=1

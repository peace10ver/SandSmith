FROM sandsmith-bench-base:1
ARG VERSION=2.0.18
RUN set -eu; \
    case "$VERSION" in \
        2.0.18) commit=3923526c6b4c048bbecad2506c4c9963bc46cd36; sha=84c2c9f1f1500211112501162c71437fad11fdc5128e0d4127d0730a6fd12d17 ;; \
        2.0.20) commit=a196c2b244f248072a6b3ac8fb3f00ce0ff63dea; sha=8731af316b26f4f4fb2ab3ff9a1f9bdcb8796844e168c1913494db9ba25ed603 ;; \
        *) echo "Unsupported Mosquitto version: $VERSION" >&2; exit 1 ;; \
    esac; \
    curl -fsSL "https://codeload.github.com/eclipse-mosquitto/mosquitto/tar.gz/$commit" -o source.tar.gz; \
    echo "$sha  source.tar.gz" | sha256sum -c -; \
    mkdir source; tar xzf source.tar.gz -C source --strip-components=1; \
    make -C source/src -j2 WITH_CJSON=no WITH_CONTROL=no CFLAGS="-O2 -g"; \
    install -m 755 source/src/mosquitto /usr/local/sbin/mosquitto; \
    rm -rf source source.tar.gz
COPY bench/mosquitto/mosquitto.conf /bench/mosquitto.conf

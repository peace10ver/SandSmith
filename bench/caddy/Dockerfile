ARG VERSION=2.8.4
FROM caddy:${VERSION} AS upstream
FROM sandsmith-bench-base:1
COPY --from=upstream /usr/bin/caddy /usr/local/bin/caddy
RUN cp --no-preserve=xattr /usr/local/bin/caddy /tmp/caddy && mv /tmp/caddy /usr/local/bin/caddy
COPY bench/caddy/Caddyfile /bench/Caddyfile
ENV XDG_DATA_HOME=/tmp/caddy-data XDG_CONFIG_HOME=/tmp/caddy-config

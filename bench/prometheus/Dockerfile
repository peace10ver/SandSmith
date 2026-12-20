ARG VERSION=2.53.1
FROM prom/prometheus:v2.53.1@sha256:f20d3127bf2876f4a1df76246fca576b41ddf1125ed1c546fbd8b16ea55117e6 AS v2.53.1
FROM prom/prometheus:v2.53.2@sha256:cafe963e591c872d38f3ea41ff8eb22cee97917b7c97b5c0ccd43a419f11f613 AS v2.53.2
FROM v${VERSION}
COPY --from=sandsmith-bench-base:1 /bench /bench
COPY bench/prometheus/prometheus.yml /bench/prometheus.yml
ENTRYPOINT []

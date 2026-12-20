ARG VERSION=16.4
FROM sandsmith-bench-base:1 AS bench-probes
FROM postgres:16.4-bookworm@sha256:e62fbf9d3e2b49816a32c400ed2dba83e3b361e6833e624024309c35d334b412 AS pg-16.4
FROM postgres:16.5-bookworm@sha256:53f3e608f9475ce120ced2d0f430b89458d7faa28530e0b0977a6af64d294877 AS pg-16.5
FROM pg-${VERSION}
COPY --from=bench-probes /bench/probes /bench/probes
RUN apt-get update && apt-get install -y --no-install-recommends strace && rm -rf /var/lib/apt/lists/*
COPY bench/postgres/seed.sql /tmp/seed.sql
RUN install -d -o 65534 -g 65534 /opt/sandsmith-pgdata /tmp/postgres-socket \
    && gosu 65534:65534 initdb -D /opt/sandsmith-pgdata --auth=trust --locale=C --encoding=UTF8 \
    && gosu 65534:65534 postgres --single -D /opt/sandsmith-pgdata postgres < /tmp/seed.sql \
    && printf 'host postgres nobody 0.0.0.0/0 trust\n' >> /opt/sandsmith-pgdata/pg_hba.conf \
    && rm /tmp/seed.sql
ENTRYPOINT []
CMD []

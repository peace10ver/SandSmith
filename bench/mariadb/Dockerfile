ARG VERSION=10.11.7
FROM mariadb:10.11.7@sha256:27292753bb759cd22be72e3c8192f1259ef47010c8634b5da0bc886845efe9fd AS v10.11.7
FROM mariadb:10.11.8@sha256:75f6e61397758489d1dccf95db33b6b49ebfc7ec1253d40060fdf8ceb7f938a3 AS v10.11.8
FROM v${VERSION}
# The benchmark runs as 65534 without capabilities, so the data directory is prepared at build time.
RUN mariadb-install-db --datadir=/opt/sandsmith-mariadb --skip-test-db --auth-root-authentication-method=normal >/dev/null \
    && chown -R 65534:65534 /opt/sandsmith-mariadb
COPY --from=sandsmith-bench-base:1 /bench /bench
ENTRYPOINT []

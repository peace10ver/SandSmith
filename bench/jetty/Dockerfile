ARG VERSION=12.0.11
FROM jetty:12.0.11-jdk17@sha256:b2b3062279432dcdebe42f72b66b4a15bfc5e2d81f96157e9b8fcc482eb331da AS v12.0.11
FROM jetty:12.0.12-jdk17@sha256:d0f5ecd1115b232f2ab8479b94c9e713f82a1b7a61cc492d52414fe5b3851c47 AS v12.0.12
FROM v${VERSION}
USER root
RUN mkdir -p /opt/jetty-base/webapps/ROOT && cd /opt/jetty-base \
    && java -jar "$JETTY_HOME/start.jar" --add-modules=http,ee10-deploy,ee10-jsp >/dev/null
COPY bench/jetty/webapp/ /opt/jetty-base/webapps/ROOT/
RUN chown -R 65534:65534 /opt/jetty-base
COPY --from=sandsmith-bench-base:1 /bench /bench
ENV TMPDIR=/tmp
ENTRYPOINT []

ARG VERSION=3.13.6
FROM rabbitmq:3.13.6-management@sha256:b61a8a862766e4c5b526dd0cb0c382b3f006f25b21d9bf7e425ae6c7011ee87b AS v3.13.6
FROM rabbitmq:3.13.7-management@sha256:e582c0bc7766f3342496d8485efb5a1df782b5ce3886ad017e2eaae442311f69 AS v3.13.7
FROM v${VERSION}
COPY --from=sandsmith-bench-base:1 /bench /bench
COPY bench/rabbitmq/rabbitmq.conf bench/rabbitmq/enabled_plugins /bench/
# Runs as 65534: every writable path lives under /tmp.
ENV HOME=/tmp RABBITMQ_CONFIG_FILE=/bench/rabbitmq.conf RABBITMQ_ENABLED_PLUGINS_FILE=/bench/enabled_plugins \
    RABBITMQ_MNESIA_BASE=/tmp/rabbitmq/mnesia RABBITMQ_LOG_BASE=/tmp/rabbitmq/log RABBITMQ_NODENAME=rabbit@localhost
ENTRYPOINT []

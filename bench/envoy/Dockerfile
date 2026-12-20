ARG VERSION=1.31.0
FROM envoyproxy/envoy:v1.31.0@sha256:2bf7f042e3960e3904864cb09c174498e20a06859a5c394b7e3a6528a649b1da AS v1.31.0
FROM envoyproxy/envoy:v1.31.1@sha256:eca2c8c4eba709d08e54a0cc22731dcc3f2ccfa5f3aa1c1e85adf653acfacaf0 AS v1.31.1
FROM v${VERSION}
COPY --from=sandsmith-bench-base:1 /bench /bench
ENTRYPOINT []

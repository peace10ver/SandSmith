FROM golang:1.22.5-alpine3.20@sha256:0d3653dd6f35159ec6e3d10263a42372f6f194c3dea0b35235d72aabde86486e AS build
ARG VERSION=3.5.14
WORKDIR /src
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build set -eu; \
    case "$VERSION" in \
        3.5.14) commit=bf51a53a7e0452a7e44783c24ec048e6981dd2d7; sha=f719abbea53f622c1b203c09b3f0465aa1930d0395be56fda62ce19d020e363e ;; \
        3.5.15) commit=9a5533382d84999e4e79642e1ec0f8bfa9b70ba8; sha=fc83e5f060e4c5620fdec7b4c164e37c79d182e9b34b6601cd76ee8877c08e27 ;; \
        *) echo "Unsupported etcd version: $VERSION" >&2; exit 1 ;; \
    esac; \
    wget -qO source.tar.gz "https://codeload.github.com/etcd-io/etcd/tar.gz/$commit"; \
    echo "$sha  source.tar.gz" | sha256sum -c -; \
    tar xzf source.tar.gz --strip-components=1; \
    cd server; CGO_ENABLED=0 go build -mod=readonly -o /etcd .

FROM sandsmith-bench-base:1
COPY --from=build /etcd /usr/local/bin/etcd

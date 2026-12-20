FROM golang:1.22.5-alpine3.20@sha256:0d3653dd6f35159ec6e3d10263a42372f6f194c3dea0b35235d72aabde86486e AS build
ARG VERSION=2.10.17
WORKDIR /src
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build set -eu; \
    case "$VERSION" in \
        2.10.17) commit=b91de0356018b56dc423f9598f3d5b2ce4c53ac9; sha=adcc2980c8f8f00dbe5f3c4115ea8e64efdf21bdc8a4174d48a400d71be5bff3 ;; \
        2.10.18) commit=57d23acf2737d692c24116476e12111c6499d96b; sha=2d124fefeb8d5819a29631997bcedf6ebc77155281e9079e7ebe0152ac0ed15a ;; \
        *) echo "Unsupported NATS version: $VERSION" >&2; exit 1 ;; \
    esac; \
    wget -qO source.tar.gz "https://codeload.github.com/nats-io/nats-server/tar.gz/$commit"; \
    echo "$sha  source.tar.gz" | sha256sum -c -; \
    tar xzf source.tar.gz --strip-components=1; \
    CGO_ENABLED=0 go build -mod=readonly -o /nats-server .

FROM sandsmith-bench-base:1
COPY --from=build /nats-server /usr/local/bin/nats-server

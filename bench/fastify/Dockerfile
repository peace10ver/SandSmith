ARG VERSION=4.28.0
FROM node:20.15.1-bookworm-slim@sha256:b21bcf3e7b6e68d723eabedc6067974950941167b5d7a9e414bd5ac2011cd1c4
ARG VERSION
WORKDIR /opt/app
# shortcut: only fastify itself is pinned; its dependencies resolve within their semver ranges at build time.
RUN npm install --omit=dev --no-audit --no-fund "fastify@${VERSION}" && npm cache clean --force
COPY --from=sandsmith-bench-base:1 /bench /bench
COPY bench/fastify/app.js /opt/app/app.js
ENTRYPOINT []

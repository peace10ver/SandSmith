FROM python:3.11.9-slim-bookworm@sha256:8fb099199b9f2d70342674bd9dbccd3ed03a258f26bbd1d556822c6dfc60c317 AS python

FROM sandsmith-bench-base:1
ARG VERSION=22.0.0
COPY --from=python /usr/local/ /usr/local/
COPY --from=python /usr/lib/x86_64-linux-gnu/libexpat.so.1.8.10 /usr/local/lib/libexpat.so.1
RUN set -eu; \
    case "$VERSION" in \
        22.0.0) commit=f63d59e4d73a8ee28748d2c700fb81c8780bc419; sha=a14e56fd4b85b08ca97c3b1e1d24483c9e23258859fcfabb449414cd8b52cac3 ;; \
        23.0.0) commit=411986d6191114dd1d1bbb9c72c948dbf0ef0425; sha=ea08fd2743af3c27d2bc64a417f0cd7e4cff652fb0c49ba2e12d4ff3a824495a ;; \
        *) echo "Unsupported Gunicorn version: $VERSION" >&2; exit 1 ;; \
    esac; \
    ldconfig; \
    curl -fsSL "https://codeload.github.com/benoitc/gunicorn/tar.gz/$commit" -o source.tar.gz; \
    echo "$sha  source.tar.gz" | sha256sum -c -; \
    mkdir -p /opt/gunicorn; tar xzf source.tar.gz -C /opt/gunicorn --strip-components=1; \
    curl -fsSL https://files.pythonhosted.org/packages/08/aa/cc0199a5f0ad350994d660967a8efb233fe0416e4639146c089643407ce6/packaging-24.1-py3-none-any.whl -o packaging-24.1-py3-none-any.whl; \
    echo "5b8f2217dbdbd2f7f384c41c628544e6d52f2d0f53c6d0c3ea61aa5d1d7ff124  packaging-24.1-py3-none-any.whl" | sha256sum -c -; \
    python3 -m pip install --no-index --no-deps ./packaging-24.1-py3-none-any.whl; \
    rm source.tar.gz packaging-24.1-py3-none-any.whl
COPY bench/gunicorn/app.py /bench/bench_app.py
ENV PYTHONPATH=/opt/gunicorn PYTHONDONTWRITEBYTECODE=1

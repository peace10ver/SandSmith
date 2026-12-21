#!/usr/bin/env bash
# Installs pinned, SHA-256-verified tools into output/_toolchain (git-ignored).
# Usage: tools/install-deps.sh [go] [spoc] [k8s]   (no arguments installs all)
# The pinned list here is the source of truth; docs/go-recorder.md explains it.
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
TOOLS=$ROOT/output/_toolchain
[ "$(uname -sm)" = "Linux x86_64" ] || { echo "only linux/amd64 is pinned" >&2; exit 1; }

GO_VERSION=go1.26.12
GO_SHA256=625e6b3f7170876645a980a9c5813c1bba8b3182ba2d06f002b8dcbb599b9f1f
SPOC_VERSION=v1.1.3
SPOC_SHA256=ccf6d54cb75c86b7a53bebbcd6dfeb0f01e056c666dc81431c8e228443f287e3
KIND_VERSION=v0.33.0
KIND_SHA256=aee6151561422756b764a4ae28e7f44cda5af5a9eead3cc9985112b1de8d8e0d
KUBECTL_VERSION=v1.38.0
KUBECTL_SHA256=1926169e7cc6b4db41157ea544fb523ef2bf610602d2685839e5628fea9c6cdd
HELM_VERSION=v4.3.3
HELM_SHA256=6cdf79e68da335e67f615c89c9ff090ff4733dbfef5ee8fd5f93ffbdd7460656

# fetch URL SHA256 DEST: download to a temp file, verify, then move into place.
fetch() {
	local tmp
	tmp=$(mktemp "$3.XXXX")
	curl -fsSL "$1" -o "$tmp"
	if ! echo "$2  $tmp" | sha256sum -c --quiet -; then
		rm -f "$tmp"
		echo "checksum mismatch for $1" >&2
		exit 1
	fi
	mv "$tmp" "$3"
}

install_go() {
	[ -x "$TOOLS/go/bin/go" ] && [ "$("$TOOLS/go/bin/go" env GOVERSION)" = "$GO_VERSION" ] && return
	mkdir -p "$TOOLS"
	fetch "https://go.dev/dl/$GO_VERSION.linux-amd64.tar.gz" "$GO_SHA256" "$TOOLS/$GO_VERSION.tar.gz"
	rm -rf "$TOOLS/go"
	tar -xzf "$TOOLS/$GO_VERSION.tar.gz" -C "$TOOLS"
	rm "$TOOLS/$GO_VERSION.tar.gz"
}

install_spoc() {
	local dest=$ROOT/output/spoc-tools/spoc-$SPOC_VERSION
	[ -x "$dest" ] && echo "$SPOC_SHA256  $dest" | sha256sum -c --quiet - && return
	mkdir -p "$(dirname "$dest")"
	fetch "https://github.com/kubernetes-sigs/security-profiles-operator/releases/download/$SPOC_VERSION/spoc.amd64" "$SPOC_SHA256" "$dest"
	chmod 755 "$dest"
}

install_k8s() {
	local dir=$TOOLS/k8s
	mkdir -p "$dir"
	if ! echo "$KIND_SHA256  $dir/kind" | sha256sum -c --quiet - >/dev/null 2>&1; then
		fetch "https://kind.sigs.k8s.io/dl/$KIND_VERSION/kind-linux-amd64" "$KIND_SHA256" "$dir/kind"
	fi
	if ! echo "$KUBECTL_SHA256  $dir/kubectl" | sha256sum -c --quiet - >/dev/null 2>&1; then
		fetch "https://dl.k8s.io/release/$KUBECTL_VERSION/bin/linux/amd64/kubectl" "$KUBECTL_SHA256" "$dir/kubectl"
	fi
	if [ "$("$dir/helm" version --short 2>/dev/null | cut -d+ -f1)" != "$HELM_VERSION" ]; then
		fetch "https://get.helm.sh/helm-$HELM_VERSION-linux-amd64.tar.gz" "$HELM_SHA256" "$dir/helm.tgz"
		tar -xzf "$dir/helm.tgz" -C "$dir" --strip-components=1 linux-amd64/helm
		rm "$dir/helm.tgz"
	fi
	chmod 755 "$dir/kind" "$dir/kubectl" "$dir/helm"
}

[ $# -gt 0 ] || set -- go spoc k8s
for item in "$@"; do
	case $item in
	go) install_go ;;
	spoc) install_spoc ;;
	k8s) install_k8s ;;
	*) echo "unknown item: $item (expected go, spoc or k8s)" >&2; exit 2 ;;
	esac
	echo "ok: $item"
done

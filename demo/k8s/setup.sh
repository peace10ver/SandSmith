#!/usr/bin/env bash
# Deploy the demo from a fresh clone: install pinned tools, build sandsmith and
# the images, install the container layer as a Localhost seccomp profile on the
# kind node, apply the pods. Needs Docker, curl and (if go is missing) network.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
cd "$ROOT"
source demo/versions.env
K8S=$ROOT/output/_toolchain/k8s
export KUBECONFIG=$K8S/kubeconfig PATH=$K8S:$PATH
LAYERS=${LAYERS:-demo/profiles/nginx/$NGINX_VERSION}
context=$(mktemp -d)
trap 'rm -rf "$context"' EXIT

tools/install-deps.sh k8s
if [[ $("$K8S/k9s" version -s 2>/dev/null | awk '/Version/ {print $2}') != "$K9S_VERSION" ]]; then
  curl -fsSL "https://github.com/derailed/k9s/releases/download/$K9S_VERSION/k9s_Linux_amd64.tar.gz" -o "$context/k9s.tgz"
  echo "$K9S_SHA256  $context/k9s.tgz" | sha256sum -c --quiet
  tar -xzf "$context/k9s.tgz" -C "$K8S" k9s
fi
GO=$(command -v go || true)
[[ -n $GO ]] || { tools/install-deps.sh go; GO=$ROOT/output/_toolchain/go/bin/go; }

mkdir "$context/image"
CGO_ENABLED=0 "$GO" build -o "$context/image/sandsmith" ./cmd/sandsmith
cp "$LAYERS/runtime.json" "$context/image/"
chmod 755 "$context/image/sandsmith"; chmod 644 "$context/image/runtime.json"
docker image inspect sandsmith-bench-base:1 >/dev/null 2>&1 ||
  docker build -t sandsmith-bench-base:1 -f bench/common/Dockerfile .
docker image inspect "$BASE_IMAGE" >/dev/null 2>&1 ||
  docker build -t "$BASE_IMAGE" --build-arg VERSION="$NGINX_VERSION" -f bench/nginx/Dockerfile .
docker build -q --build-arg BASE_IMAGE="$BASE_IMAGE" -t "$DEMO_IMAGE" -f demo/k8s/Dockerfile "$context/image"

kind get clusters | grep -qx "$KIND_CLUSTER" || kind create cluster --name "$KIND_CLUSTER" --image "$KIND_NODE_IMAGE"
kind load docker-image "$DEMO_IMAGE" --name "$KIND_CLUSTER"
node=$KIND_CLUSTER-control-plane
docker exec "$node" mkdir -p /var/lib/kubelet/seccomp/profiles
docker cp "$LAYERS/container.json" "$node:/var/lib/kubelet/seccomp/profiles/sandsmith-nginx.json"
kubectl delete namespace sandsmith-demo --ignore-not-found --wait
kubectl apply -f demo/k8s/demo.yaml
kubectl -n sandsmith-demo wait --for=condition=Ready pod --all --timeout=120s
kubectl -n sandsmith-demo get pods -o wide
echo "Open it with demo/k8s/k9s.sh; delete it with: $K8S/kind delete cluster --name $KIND_CLUSTER"

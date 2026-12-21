#!/usr/bin/env bash
# Deploy the demo into the kind cluster: build the image, load it, install the
# container layer as a Localhost seccomp profile on the node, apply the pods.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
source "$ROOT/demo/versions.env"
K8S=$ROOT/output/_toolchain/k8s
export KUBECONFIG=$K8S/kubeconfig PATH=$K8S:$PATH
BIN=${BIN:-$ROOT/output/sandsmith-v87}
LAYERS=${LAYERS:-$ROOT/output/repeat-v87dev/r1/layers/nginx/$NGINX_VERSION}
echo "$SANDSMITH_SHA256  $BIN" | sha256sum -c --quiet
[[ $("$BIN" version) == "sandsmith $SANDSMITH_VERSION" ]]
kind get clusters | grep -qx "$KIND_CLUSTER" || kind create cluster --name "$KIND_CLUSTER" --image "$KIND_NODE_IMAGE"
context=$(mktemp -d)
trap 'rm -rf "$context"' EXIT
cp "$BIN" "$context/sandsmith"
cp "$LAYERS/runtime.json" "$context/runtime.json"
chmod 755 "$context/sandsmith"; chmod 644 "$context/runtime.json"
docker build -q --build-arg BASE_IMAGE="$BASE_IMAGE" -t "$DEMO_IMAGE" -f "$ROOT/demo/k8s/Dockerfile" "$context"
kind load docker-image "$DEMO_IMAGE" --name "$KIND_CLUSTER"
node=$KIND_CLUSTER-control-plane
docker exec "$node" mkdir -p /var/lib/kubelet/seccomp/profiles
docker cp "$LAYERS/container.json" "$node:/var/lib/kubelet/seccomp/profiles/sandsmith-nginx.json"
kubectl delete namespace sandsmith-demo --ignore-not-found --wait
kubectl apply -f "$ROOT/demo/k8s/demo.yaml"
kubectl -n sandsmith-demo wait --for=condition=Ready pod --all --timeout=120s
kubectl -n sandsmith-demo get pods -o wide

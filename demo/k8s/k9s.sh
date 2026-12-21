#!/usr/bin/env bash
# Open k9s on the demo with the Shift-Z attack plugin; your own k9s settings stay untouched.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
K8S=$ROOT/output/_toolchain/k8s
H=$ROOT/output/demo/k9s-home
mkdir -p "$H/config/k9s"
cp "$ROOT"/demo/k8s/k9s/*.yaml "$H/config/k9s/"
export KUBECONFIG=$K8S/kubeconfig PATH=$K8S:$PATH
export XDG_CONFIG_HOME=$H/config XDG_STATE_HOME=$H/state XDG_DATA_HOME=$H/data XDG_CACHE_HOME=$H/cache
exec "$K8S/k9s" -n sandsmith-demo -c pods

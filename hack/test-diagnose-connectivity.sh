#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
CONTEXT="${KUBE_CONTEXT:-kind-kubeplumb}"
SCENARIO="${ROOT_DIR}/hack/scenarios/network-policy-ingress-deny.yaml"

cd "${ROOT_DIR}"
kubectl --context "${CONTEXT}" cluster-info >/dev/null
kubectl --context "${CONTEXT}" apply -f "${SCENARIO}"
kubectl --context "${CONTEXT}" wait \
  --for=condition=Ready pod/client pod/web \
  --namespace scenario-networkpolicy \
  --timeout=180s

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "${TMP_DIR}"' EXIT
SERVER_BIN="${TMP_DIR}/kubeplumb_mcp.exe"

go build -o "${SERVER_BIN}" ./cmd/kubeplumb_mcp
go run ./hack/diagnose-connectivity-smoke \
  --server "${SERVER_BIN}" \
  --context "${CONTEXT}"

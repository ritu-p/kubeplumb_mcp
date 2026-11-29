# kubeplumb_mcp

An MCP server that tells on-call engineers **why pod A cannot reach service B** in a Kubernetes cluster.

Most Kubernetes MCP servers hand the model raw `kubectl` output and let it improvise. This one runs deterministic checks along the network path and returns a structured result with evidence

Status: Five diagnostic tools are implemented.

## Tools

| Tool | Status | What it checks |
|---|---|---|
| `check_service` | Working | The Service exists, exposes the port, selects Ready pods, resolves named targetPorts, and has ready endpoints |
| `check_dns` | Working | Checks the cluster DNS Service, port 53, CoreDNS pod readiness, and ready endpoints through the Kubernetes API; does not perform a DNS query |
| `evaluate_network_policies` | Working | Evaluates standard Kubernetes NetworkPolicy egress and ingress for a source pod to destination pod flow and port; does not verify CNI-specific policy layers or packet delivery |
| `diagnose_connectivity` | Working | Checks cluster DNS, destination Service health, then NetworkPolicy for every ready backend |
| `detect_idle_timeout` | Working | Holds a TCP connection from a source Pod to an in-cluster Service and measures whether/when it closes, for up to 60 seconds |
| `run_probe` | Planned | Live connection test from an ephemeral container, on user approval |

Every tool returns the same shape:

```json
{
  "verdict": "blocked",
  "failed_step": "service",
  "reason": "The selector of Service scenario-selector/web matches no pods.",
  "evidence": [{"kind": "Service", "namespace": "scenario-selector", "name": "web", "detail": "selector: app=wbe"}],
  "suggested_fix": "Compare the selector with the pod labels: kubectl get pods -n scenario-selector --show-labels"
}
```

`measurement` is present for `detect_idle_timeout` and records whether the connection was established, whether it closed, its elapsed time, and the observation limit. A completed measurement has verdict `ok`; a connection still open at the limit is not evidence that it will remain open indefinitely.

## Quick start

Requires Go 1.24 or newer and access to a cluster through a kubeconfig.

```bash
go mod tidy          # first time only: resolves dependencies and writes go.sum
go test ./...
go build -o bin/kubeplumb_mcp ./cmd/kubeplumb_mcp
```

On Windows, build to `bin/kubeplumb_mcp.exe`.

### Try it on a broken cluster

```bash
./hack/kind-up.sh                                  # kind cluster with Calico
kubectl apply -f hack/scenarios/selector-mismatch.yaml
```

Then inspect the server with the MCP Inspector:

```bash
npx @modelcontextprotocol/inspector ./bin/kubeplumb_mcp
```

Call `check_service` with namespace `scenario-selector` and service `web`.
Call `check_dns` with no arguments to inspect the cluster DNS Service, CoreDNS pods, and ready endpoints through the Kubernetes API; it does not test resolution of a specific name.
Call `evaluate_network_policies` with the source and destination pod namespaces/names and the destination port to inspect NetworkPolicy decisions for that flow.
Call `diagnose_connectivity` with the source pod, destination Service, Service port, and optional protocol to run the DNS, Service, and NetworkPolicy checks in path order. NetworkPolicy checks use each backend's resolved targetPort; an `ok` result does not prove DNS resolution for a specific name or packet delivery.
Call `detect_idle_timeout` with source and destination namespaces, source pod, destination Service, and TCP Service port to open a held connection from the source Pod. It allows up to 5 seconds to establish the connection, then observes it for up to 60 seconds. Optionally select a container and set `max_wait_seconds` to a shorter observation interval:

```json
{
  "source_namespace": "scenario-networkpolicy",
  "source_pod": "client",
  "destination_namespace": "scenario-networkpolicy",
  "destination_service": "web",
  "port": 80,
  "max_wait_seconds": 15
}
```

The source container must provide `sh`, BusyBox-compatible `nc`, `awk`, `sleep`, `mkfifo`, writable `/tmp`, and readable `/proc/net/tcp` and `/proc/uptime`; ExternalName, headless, and IPv6-only Services are unsupported. The result measures when a close is observed but does not identify which component caused it.

The active probe requires `create` on `pods/exec` in the source Pod's namespace. The default [deploy/rbac.yaml](./deploy/rbac.yaml) remains read-only. For an in-cluster server using the `kubeplumb-mcp` ServiceAccount in `default`, optionally apply [deploy/active-probe-rbac.yaml](./deploy/active-probe-rbac.yaml) in each source Pod namespace; keep the ServiceAccount subject namespace set to where the server runs. When running with a local kubeconfig, grant the authenticated user equivalent namespace-scoped permission instead.

### Recreate an ingress NetworkPolicy block

Apply the scenario and wait for both pods to become Ready:

```bash
kubectl apply -f hack/scenarios/network-policy-ingress-deny.yaml
kubectl wait --for=condition=Ready pod/client pod/web -n scenario-networkpolicy --timeout=120s
```

The Service is healthy, but its policy only allows ingress from pods labeled `app=trusted`. A request from `client` should time out:

```bash
kubectl exec -n scenario-networkpolicy client -- wget -T 3 -O- http://web
```

Call `check_service` with namespace `scenario-networkpolicy` and service `web`; it should return `ok`. Then call `evaluate_network_policies` with:

```json
{
  "source_namespace": "scenario-networkpolicy",
  "source_pod": "client",
  "destination_namespace": "scenario-networkpolicy",
  "destination_pod": "web",
  "port": 80,
  "protocol": "TCP"
}
```

It should report that ingress is denied.

Or run the full API-based path check with `diagnose_connectivity`:

```json
{
  "source_namespace": "scenario-networkpolicy",
  "source_pod": "client",
  "destination_namespace": "scenario-networkpolicy",
  "destination_service": "web",
  "port": 80,
  "protocol": "TCP"
}
```

It checks cluster DNS health, Service health, and then standard NetworkPolicy rules for every ready Pod backend, stopping when an earlier check is blocked. It does not perform a DNS query or verify packet delivery.

To run this scenario and assert the live MCP tool's expected verdict on an existing kind cluster:

```bash
KUBE_CONTEXT=kind-kubeplumb bash ./hack/test-diagnose-connectivity.sh
```

The script applies the scenario, waits for both pods to become Ready, builds a temporary server binary, calls `diagnose_connectivity` through the Go MCP client, and exits nonzero unless the verdict is `blocked` at `network_policy`. It leaves the scenario resources in the cluster for inspection; it does not create or delete the cluster.

### Connect it to Claude

Claude Code:

```bash
claude mcp add kubeplumb_mcp -- /absolute/path/to/bin/kubeplumb_mcp --context kind-kubeplumb
```

Claude Desktop (`claude_desktop_config.json`):

```json
{
  "mcpServers": {
    "kubeplumb_mcp": {
      "command": "C:\\path\\to\\bin\\kubeplumb_mcp.exe",
      "args": ["--context", "kind-kubeplumb"]
    }
  }
}
```

## Flags

| Flag | Default | Meaning |
|---|---|---|
| `--kubeconfig` | `$KUBECONFIG` or `~/.kube/config` | Kubeconfig file to load |
| `--context` | current context | Kubeconfig context to use |

With no kubeconfig present, the server uses the in-cluster service account.

## Security

The standard diagnostics use read-only `get` and `list` calls. `detect_idle_timeout` is an opt-in active probe: it opens one TCP connection from the selected source container and requires `create` on `pods/exec` in that Pod's namespace. It does not execute user-provided commands, connect to external targets, or read Secrets. The optional [deploy/active-probe-rbac.yaml](./deploy/active-probe-rbac.yaml) grants only the exec subresource in its namespace; the base [deploy/rbac.yaml](./deploy/rbac.yaml) does not grant exec.

## Layout

```
cmd/kubeplumb_mcp/   entrypoint: flags, client, stdio transport
internal/diagnose/   the checks; no MCP imports, tested with a fake clientset
internal/tools/      MCP tool definitions wrapping the checks
internal/kube/       Kubernetes client construction
deploy/              RBAC manifests
hack/                local cluster script and broken scenarios for the benchmark
```

To add a check: write the function and its tests in `internal/diagnose`, register it in `internal/tools/tools.go`, add any new permissions to `deploy/rbac.yaml`, and add a broken scenario under `hack/scenarios`.

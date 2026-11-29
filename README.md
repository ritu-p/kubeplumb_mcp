# kubeplumb_mcp

An MCP server for on-call engineers that answers one question: **why can't pod A reach service B?**

Most Kubernetes MCP servers give the model `kubectl` access and leave the debugging to it. kubeplumb runs a fixed set of checks along the network path (DNS, Service, NetworkPolicy) and returns a verdict with the objects that back it up, so asking twice gives the same answer.

## Tools

| Tool | What it does |
|---|---|
| `check_service` | Service exists, exposes the port, selects Ready pods, named targetPorts resolve, EndpointSlices have ready endpoints |
| `check_dns` | `kube-system/kube-dns` Service, port 53 on UDP and TCP, CoreDNS pod readiness, ready endpoints |
| `evaluate_network_policies` | Evaluates NetworkPolicy egress and ingress for one pod-to-pod flow and port |
| `diagnose_connectivity` | Runs the three checks above in path order for a source pod and destination Service, covering every ready backend |
| `detect_idle_timeout` | Holds a TCP connection open from a source pod to a Service and reports if and when it gets closed (up to 60s) |

`run_probe` (a live connection test from an ephemeral container) is not built yet.

All tools return the same structure:

```json
{
  "verdict": "blocked",
  "failed_step": "service",
  "reason": "The selector of Service scenario-selector/web matches no pods.",
  "evidence": [{"kind": "Service", "namespace": "scenario-selector", "name": "web", "detail": "selector: app=wbe"}],
  "suggested_fix": "Compare the selector with the pod labels: kubectl get pods -n scenario-selector --show-labels"
}
```

`verdict` is `ok`, `blocked` or `inconclusive`. `detect_idle_timeout` adds a `measurement` block with the connection state and elapsed time.

### Limitations

Everything except `detect_idle_timeout` works from the Kubernetes API only. That means:

- `check_dns` never sends a DNS query, so it can't tell you whether a particular name resolves.
- Only standard `NetworkPolicy` objects are evaluated. Cilium/Calico CRDs, AdminNetworkPolicy and service mesh policy are not.
- An `ok` verdict says nothing in the API objects blocks the traffic. It is not proof that packets arrive.

## Build

Needs Go 1.24+ and a kubeconfig.

```bash
go test ./...
go build -o bin/kubeplumb_mcp ./cmd/kubeplumb_mcp     # bin/kubeplumb_mcp.exe on Windows
```

| Flag | Default | |
|---|---|---|
| `--kubeconfig` | `$KUBECONFIG` or `~/.kube/config` | kubeconfig file |
| `--context` | current context | kubeconfig context |

If no kubeconfig is found the server falls back to the in-cluster service account.

## Trying it out

`hack/kind-up.sh` creates a kind cluster with Calico so NetworkPolicies are enforced. The MCP Inspector is the quickest way to call the tools by hand:

```bash
./hack/kind-up.sh
npx @modelcontextprotocol/inspector ./bin/kubeplumb_mcp --context kind-kubeplumb
```

### Scenario 1: selector typo

```bash
kubectl apply -f hack/scenarios/selector-mismatch.yaml
```

`check_service` with namespace `scenario-selector`, service `web` returns `blocked` because the selector matches no pods.

### Scenario 2: ingress denied by NetworkPolicy

```bash
kubectl apply -f hack/scenarios/network-policy-ingress-deny.yaml
kubectl wait --for=condition=Ready pod/client pod/web -n scenario-networkpolicy --timeout=120s
```

The Service is healthy, but the policy only lets `app=trusted` pods in, so this times out:

```bash
kubectl exec -n scenario-networkpolicy client -- wget -T 3 -O- http://web
```

`check_service` on `web` says `ok`. `diagnose_connectivity` finds the block:

```json
{
  "source_namespace": "scenario-networkpolicy",
  "source_pod": "client",
  "destination_namespace": "scenario-networkpolicy",
  "destination_service": "web",
  "port": 80
}
```

`evaluate_network_policies` takes the same arguments with `destination_pod` in place of `destination_service`, if you want to check a single backend. Both accept an optional `protocol` (TCP, UDP or SCTP, default TCP).

There is a script that runs this scenario end to end against an existing cluster and fails unless the verdict is `blocked` at `network_policy`:

```bash
KUBE_CONTEXT=kind-kubeplumb bash ./hack/test-diagnose-connectivity.sh
```

It leaves the scenario resources in place afterwards.

### Idle timeout probe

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

The probe waits up to 5 seconds for the connection, then watches it for `max_wait_seconds` (default and maximum 60). `container` is optional. It tells you when the connection closed, not which hop closed it, and a connection that is still open at the limit may well be closed later.

It runs inside the source container through `pods/exec`, so the image needs `sh`, a BusyBox-style `nc`, `awk`, `sleep`, `mkfifo`, a writable `/tmp` and readable `/proc/net/tcp` and `/proc/uptime`. ExternalName, headless and IPv6-only Services are not supported.

## Using it with Claude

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

## Permissions

The API-based tools only need `get` and `list`; [deploy/rbac.yaml](./deploy/rbac.yaml) has the ClusterRole. Secrets are never read.

`detect_idle_timeout` is the exception. It needs `create` on `pods/exec` in the source pod's namespace, which the base role does not grant. Apply [deploy/active-probe-rbac.yaml](./deploy/active-probe-rbac.yaml) in each namespace where you want to allow it (leave the ServiceAccount subject pointing at the namespace the server runs in), or give your own user the equivalent when running from a local kubeconfig. The probe runs a fixed script, takes no user-supplied commands and only connects to in-cluster Services.

## Layout

```
cmd/kubeplumb_mcp/   entrypoint
internal/diagnose/   the checks (no MCP imports, tested with a fake clientset)
internal/tools/      MCP tool definitions
internal/kube/       client setup
deploy/              RBAC
hack/                kind script, scenarios, smoke test
```

Adding a check: write it with tests in `internal/diagnose`, register it in `internal/tools/tools.go`, add any RBAC it needs to `deploy/rbac.yaml`, and drop a broken scenario in `hack/scenarios`.

## License

Copyright 2026 ritu-p. Licensed under the [Apache License 2.0](LICENSE).

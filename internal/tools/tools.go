// Package tools registers the diagnose checks as MCP tools.
package tools

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"

	"github.com/ritu-p/kubeplumb_mcp/internal/diagnose"
)

const (
	callTimeout            = 20 * time.Second
	idleTimeoutCallTimeout = 85 * time.Second // has to outlast the 60s observation window
	runProbeCallTimeout    = 120 * time.Second
)

func Register(s *mcp.Server, cs kubernetes.Interface, restConfig *rest.Config) {
	notDestructive := false
	destructive := true
	notOpenWorld := false
	mcp.AddTool(s, &mcp.Tool{
		Name: "check_service",
		Description: "Check whether a Kubernetes Service can route traffic to a ready backend. " +
			"Verifies that the Service exists, exposes the port, has a selector that matches pods, " +
			"that those pods are Ready, that named targetPorts resolve, and that its EndpointSlices " +
			"hold ready endpoints. Read-only. Use it when a client gets timeouts, connection refused, " +
			"or 503s calling a Service. It does not evaluate NetworkPolicies or DNS.",
		Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true, IdempotentHint: true},
	}, checkService(cs))

	mcp.AddTool(s, &mcp.Tool{
		Name: "check_dns",
		Description: "Check API-visible cluster DNS health. Verifies the kube-system/kube-dns " +
			"Service, its UDP and TCP port 53, selected pod readiness, and ready EndpointSlice endpoints. " +
			"It does not perform a DNS query or prove that a particular name resolves.",
		Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true, IdempotentHint: true},
	}, checkDNS(cs))

	mcp.AddTool(s, &mcp.Tool{
		Name: "evaluate_network_policies",
		Description: "Evaluate standard Kubernetes NetworkPolicy ingress and egress rules for a specific " +
			"source pod to destination pod flow and destination port. Protocol defaults to TCP. " +
			"CNI-specific policy layers and actual packet delivery are not verified.",
		Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true, IdempotentHint: true},
	}, evaluateNetworkPolicies(cs))

	mcp.AddTool(s, &mcp.Tool{
		Name: "diagnose_connectivity",
		Description: "Diagnose connectivity from a source pod to a destination Service in path order: " +
			"cluster DNS health, Service health, then standard NetworkPolicy rules for every ready Pod backend. " +
			"NetworkPolicy checks use the resolved backend targetPort. This API-based check does not query DNS " +
			"or verify packet delivery.",
		Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true, IdempotentHint: true},
	}, diagnoseConnectivity(cs))

	mcp.AddTool(s, &mcp.Tool{
		Name: "detect_idle_timeout",
		Description: "Measure when a held-open TCP connection from a source Pod container to an in-cluster " +
			"Service closes. This requires permission to run commands in the source Pod and a container with basic networking and shell tools, plus a writable temporary folder and access to connection status. " +
			"Allows up to 5 seconds to establish the connection and observes it for at most 60 seconds; a connection that remains open through the limit is reported as such. " +
			"This active probe reports timing only and does not attribute the close to a specific component.",
		Annotations: &mcp.ToolAnnotations{
			ReadOnlyHint:    false,
			DestructiveHint: &notDestructive,
			IdempotentHint:  false,
			OpenWorldHint:   &notOpenWorld,
		},
	}, detectIdleTimeout(cs, restConfig))

	mcp.AddTool(s, &mcp.Tool{
		Name: "run_probe",
		Description: "After explicit user approval, add a fixed-command BusyBox ephemeral container to a running source Pod " +
			"and attempt one TCP connection to an in-cluster Service. It requires update on pods/ephemeralcontainers " +
			"and get on pods/log. The ephemeral-container entry remains in the Pod spec until the Pod is recreated; " +
			"this tool accepts no external targets or user-supplied commands.",
		Annotations: &mcp.ToolAnnotations{
			ReadOnlyHint:    false,
			DestructiveHint: &destructive,
			IdempotentHint:  false,
			OpenWorldHint:   &notOpenWorld,
		},
	}, runProbe(cs))
}

type CheckServiceInput struct {
	Namespace string `json:"namespace" jsonschema:"namespace of the Service"`
	Service   string `json:"service" jsonschema:"name of the Service"`
	Port      int    `json:"port,omitempty" jsonschema:"service port the client connects to; omit to check every port"`
}

func checkService(cs kubernetes.Interface) mcp.ToolHandlerFor[CheckServiceInput, diagnose.Result] {
	return func(ctx context.Context, _ *mcp.CallToolRequest, in CheckServiceInput) (*mcp.CallToolResult, diagnose.Result, error) {
		if in.Namespace == "" || in.Service == "" {
			return nil, diagnose.Result{}, errors.New("namespace and service are required")
		}
		if in.Port < 0 || in.Port > 65535 {
			return nil, diagnose.Result{}, errors.New("port must be between 1 and 65535")
		}
		ctx, cancel := context.WithTimeout(ctx, callTimeout)
		defer cancel()

		res, err := diagnose.CheckService(ctx, cs, in.Namespace, in.Service, in.Port)
		return nil, res, err
	}
}

type CheckDNSInput struct{}

func checkDNS(cs kubernetes.Interface) mcp.ToolHandlerFor[CheckDNSInput, diagnose.Result] {
	return func(ctx context.Context, _ *mcp.CallToolRequest, _ CheckDNSInput) (*mcp.CallToolResult, diagnose.Result, error) {
		ctx, cancel := context.WithTimeout(ctx, callTimeout)
		defer cancel()

		res, err := diagnose.CheckDNS(ctx, cs)
		return nil, res, err
	}
}

type EvaluateNetworkPoliciesInput struct {
	SourceNamespace      string `json:"source_namespace" jsonschema:"namespace of the source pod"`
	SourcePod            string `json:"source_pod" jsonschema:"name of the source pod"`
	DestinationNamespace string `json:"destination_namespace" jsonschema:"namespace of the destination pod"`
	DestinationPod       string `json:"destination_pod" jsonschema:"name of the destination pod"`
	Port                 int    `json:"port" jsonschema:"destination port number from 1 through 65535"`
	Protocol             string `json:"protocol,omitempty" jsonschema:"TCP, UDP, or SCTP; defaults to TCP"`
}

func evaluateNetworkPolicies(cs kubernetes.Interface) mcp.ToolHandlerFor[EvaluateNetworkPoliciesInput, diagnose.Result] {
	return func(ctx context.Context, _ *mcp.CallToolRequest, in EvaluateNetworkPoliciesInput) (*mcp.CallToolResult, diagnose.Result, error) {
		if in.SourceNamespace == "" || in.SourcePod == "" ||
			in.DestinationNamespace == "" || in.DestinationPod == "" {
			return nil, diagnose.Result{}, errors.New("source and destination namespaces and pod names are required")
		}
		if in.Port < 1 || in.Port > 65535 {
			return nil, diagnose.Result{}, errors.New("destination port must be between 1 and 65535")
		}
		protocol := corev1.ProtocolTCP
		if in.Protocol != "" {
			protocol = corev1.Protocol(strings.ToUpper(strings.TrimSpace(in.Protocol)))
		}
		if protocol != corev1.ProtocolTCP &&
			protocol != corev1.ProtocolUDP &&
			protocol != corev1.ProtocolSCTP {
			return nil, diagnose.Result{}, errors.New("protocol must be TCP, UDP, or SCTP")
		}

		ctx, cancel := context.WithTimeout(ctx, callTimeout)
		defer cancel()

		result, err := diagnose.EvaluateNetworkPolicies(ctx, cs, diagnose.NetworkPolicyFlow{
			SourceNamespace:      in.SourceNamespace,
			SourcePod:            in.SourcePod,
			DestinationNamespace: in.DestinationNamespace,
			DestinationPod:       in.DestinationPod,
			Port:                 in.Port,
			Protocol:             protocol,
		})
		return nil, result, err
	}
}

type DiagnoseConnectivityInput struct {
	SourceNamespace      string `json:"source_namespace" jsonschema:"namespace of the source pod"`
	SourcePod            string `json:"source_pod" jsonschema:"name of the source pod"`
	DestinationNamespace string `json:"destination_namespace" jsonschema:"namespace of the destination Service"`
	DestinationService   string `json:"destination_service" jsonschema:"name of the destination Service"`
	Port                 int    `json:"port" jsonschema:"destination Service port number from 1 through 65535"`
	Protocol             string `json:"protocol,omitempty" jsonschema:"TCP, UDP, or SCTP; defaults to TCP"`
}

func diagnoseConnectivity(cs kubernetes.Interface) mcp.ToolHandlerFor[DiagnoseConnectivityInput, diagnose.Result] {
	return func(ctx context.Context, _ *mcp.CallToolRequest, in DiagnoseConnectivityInput) (*mcp.CallToolResult, diagnose.Result, error) {
		if in.SourceNamespace == "" || in.SourcePod == "" ||
			in.DestinationNamespace == "" || in.DestinationService == "" {
			return nil, diagnose.Result{}, errors.New("source namespace and pod, and destination namespace and service are required")
		}
		if in.Port < 1 || in.Port > 65535 {
			return nil, diagnose.Result{}, errors.New("destination Service port must be between 1 and 65535")
		}
		protocol := corev1.ProtocolTCP
		if in.Protocol != "" {
			protocol = corev1.Protocol(strings.ToUpper(strings.TrimSpace(in.Protocol)))
		}
		if protocol != corev1.ProtocolTCP &&
			protocol != corev1.ProtocolUDP &&
			protocol != corev1.ProtocolSCTP {
			return nil, diagnose.Result{}, errors.New("protocol must be TCP, UDP, or SCTP")
		}

		ctx, cancel := context.WithTimeout(ctx, callTimeout)
		defer cancel()

		result, err := diagnose.DiagnoseConnectivity(ctx, cs, diagnose.ConnectivityFlow{
			SourceNamespace:      in.SourceNamespace,
			SourcePod:            in.SourcePod,
			DestinationNamespace: in.DestinationNamespace,
			DestinationService:   in.DestinationService,
			Port:                 in.Port,
			Protocol:             protocol,
		})
		return nil, result, err
	}
}

type DetectIdleTimeoutInput struct {
	SourceNamespace      string `json:"source_namespace" jsonschema:"namespace of the source pod"`
	SourcePod            string `json:"source_pod" jsonschema:"name of the source pod"`
	Container            string `json:"container,omitempty" jsonschema:"optional running container in the source pod; defaults to the kubectl default or first container"`
	DestinationNamespace string `json:"destination_namespace" jsonschema:"namespace of the destination Service"`
	DestinationService   string `json:"destination_service" jsonschema:"name of the destination Service"`
	Port                 int    `json:"port" jsonschema:"TCP Service port number from 1 through 65535"`
	MaxWaitSeconds       int    `json:"max_wait_seconds,omitempty" jsonschema:"maximum observation period from 1 through 60 seconds; defaults to 60"`
}

func detectIdleTimeout(cs kubernetes.Interface, restConfig *rest.Config) mcp.ToolHandlerFor[DetectIdleTimeoutInput, diagnose.Result] {
	return func(ctx context.Context, _ *mcp.CallToolRequest, in DetectIdleTimeoutInput) (*mcp.CallToolResult, diagnose.Result, error) {
		if in.SourceNamespace == "" || in.SourcePod == "" ||
			in.DestinationNamespace == "" || in.DestinationService == "" {
			return nil, diagnose.Result{}, errors.New("source namespace and pod, and destination namespace and service are required")
		}
		if in.Port < 1 || in.Port > 65535 {
			return nil, diagnose.Result{}, errors.New("destination Service TCP port must be between 1 and 65535")
		}
		if in.MaxWaitSeconds < 0 || in.MaxWaitSeconds > diagnose.MaxIdleTimeoutObservationSeconds {
			return nil, diagnose.Result{}, errors.New("max_wait_seconds must be between 1 and 60 when provided")
		}

		ctx, cancel := context.WithTimeout(ctx, idleTimeoutCallTimeout)
		defer cancel()

		result, err := diagnose.DetectIdleTimeout(ctx, cs, restConfig, diagnose.IdleTimeoutFlow{
			SourceNamespace:      in.SourceNamespace,
			SourcePod:            in.SourcePod,
			Container:            in.Container,
			DestinationNamespace: in.DestinationNamespace,
			DestinationService:   in.DestinationService,
			Port:                 in.Port,
			MaxWaitSeconds:       in.MaxWaitSeconds,
		})
		return nil, result, err
	}
}

type RunProbeInput struct {
	SourceNamespace      string `json:"source_namespace" jsonschema:"namespace of the source pod"`
	SourcePod            string `json:"source_pod" jsonschema:"name of the source pod"`
	DestinationNamespace string `json:"destination_namespace" jsonschema:"namespace of the destination Service"`
	DestinationService   string `json:"destination_service" jsonschema:"name of the destination Service"`
	Port                 int    `json:"port" jsonschema:"TCP Service port number from 1 through 65535"`
	TimeoutSeconds       int    `json:"timeout_seconds,omitempty" jsonschema:"connection timeout from 1 through 30 seconds; defaults to 5"`
	Approved             bool   `json:"approved" jsonschema:"must be true after the user approves adding an ephemeral container to the source Pod"`
}

func runProbe(cs kubernetes.Interface) mcp.ToolHandlerFor[RunProbeInput, diagnose.Result] {
	return func(ctx context.Context, _ *mcp.CallToolRequest, in RunProbeInput) (*mcp.CallToolResult, diagnose.Result, error) {
		if !in.Approved {
			return nil, diagnose.Result{}, errors.New("run_probe requires explicit user approval (approved must be true)")
		}
		if in.SourceNamespace == "" || in.SourcePod == "" ||
			in.DestinationNamespace == "" || in.DestinationService == "" {
			return nil, diagnose.Result{}, errors.New("source namespace and pod, and destination namespace and service are required")
		}
		if in.Port < 1 || in.Port > 65535 {
			return nil, diagnose.Result{}, errors.New("destination Service TCP port must be between 1 and 65535")
		}
		if in.TimeoutSeconds < 0 || in.TimeoutSeconds > diagnose.MaxRunProbeTimeoutSeconds {
			return nil, diagnose.Result{}, errors.New("timeout_seconds must be between 1 and 30 when provided")
		}

		ctx, cancel := context.WithTimeout(ctx, runProbeCallTimeout)
		defer cancel()

		result, err := diagnose.RunProbe(ctx, cs, diagnose.RunProbeFlow{
			SourceNamespace:      in.SourceNamespace,
			SourcePod:            in.SourcePod,
			DestinationNamespace: in.DestinationNamespace,
			DestinationService:   in.DestinationService,
			Port:                 in.Port,
			TimeoutSeconds:       in.TimeoutSeconds,
			Approved:             in.Approved,
		})
		return nil, result, err
	}
}

package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/ritu-p/kubeplumb_mcp/internal/diagnose"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run() error {
	serverPath := flag.String("server", "", "path to the kubeplumb_mcp server binary")
	kubeContext := flag.String("context", "kind-kubeplumb", "Kubernetes context for the server")
	flag.Parse()
	if *serverPath == "" {
		return fmt.Errorf("--server is required")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	client := mcp.NewClient(&mcp.Implementation{Name: "kubeplumb-connectivity-smoke", Version: "1.0.0"}, nil)
	command := exec.CommandContext(ctx, *serverPath, "--context", *kubeContext)
	session, err := client.Connect(ctx, &mcp.CommandTransport{Command: command}, nil)
	if err != nil {
		return fmt.Errorf("connect to kubeplumb_mcp: %w", err)
	}
	defer session.Close()

	result, err := session.CallTool(ctx, &mcp.CallToolParams{
		Name: "diagnose_connectivity",
		Arguments: map[string]any{
			"source_namespace":      "scenario-networkpolicy",
			"source_pod":            "client",
			"destination_namespace": "scenario-networkpolicy",
			"destination_service":   "web",
			"port":                  80,
			"protocol":              "TCP",
		},
	})
	if err != nil {
		return fmt.Errorf("call diagnose_connectivity: %w", err)
	}
	if result.IsError {
		return fmt.Errorf("diagnose_connectivity returned an error: %v", result.GetError())
	}

	encoded, err := json.Marshal(result.StructuredContent)
	if err != nil {
		return fmt.Errorf("encode tool result: %w", err)
	}
	var diagnosis diagnose.Result
	if err := json.Unmarshal(encoded, &diagnosis); err != nil {
		return fmt.Errorf("decode tool result: %w", err)
	}
	if diagnosis.Verdict != diagnose.VerdictBlocked || diagnosis.FailedStep != diagnose.StepNetworkPolicy {
		return fmt.Errorf("expected blocked at %q, got verdict=%q failed_step=%q reason=%q",
			diagnose.StepNetworkPolicy, diagnosis.Verdict, diagnosis.FailedStep, diagnosis.Reason)
	}
	hasDNSService, hasDestinationService, hasExpectedPolicy := false, false, false
	for _, item := range diagnosis.Evidence {
		switch {
		case item.Kind == "Service" && item.Namespace == "kube-system" && item.Name == "kube-dns":
			hasDNSService = true
		case item.Kind == "Service" && item.Namespace == "scenario-networkpolicy" && item.Name == "web":
			hasDestinationService = true
		case item.Kind == "NetworkPolicy" && item.Namespace == "scenario-networkpolicy" &&
			item.Name == "web-allow-trusted-only" &&
			item.Detail == "ingress: selected destination pod; no rule allows this flow":
			hasExpectedPolicy = true
		}
	}
	if !hasDNSService || !hasDestinationService || !hasExpectedPolicy {
		return fmt.Errorf("expected DNS, destination Service, and deny-policy evidence; got %+v", diagnosis.Evidence)
	}

	output := json.NewEncoder(os.Stdout)
	output.SetIndent("", "  ")
	if err := output.Encode(diagnosis); err != nil {
		return fmt.Errorf("write tool result: %w", err)
	}
	return nil
}

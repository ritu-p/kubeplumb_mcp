package diagnose

import (
	"context"
	"fmt"
	"sort"
	"strings"

	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/client-go/kubernetes"
)

// ConnectivityFlow identifies a source pod, destination Service, and port to diagnose.
type ConnectivityFlow struct {
	SourceNamespace      string
	SourcePod            string
	DestinationNamespace string
	DestinationService   string
	Port                 int
	Protocol             corev1.Protocol
}

// DiagnoseConnectivity runs DNS, Service, and NetworkPolicy checks in path order.
// It checks:
//   - that the cluster DNS Service, CoreDNS Pods, and DNS endpoints are healthy;
//   - that the destination Service exposes the requested port and has ready backends;
//   - that standard NetworkPolicy rules allow traffic to every ready backend Pod,
//     using the resolved targetPort.
//
// It does not perform a DNS query or verify packet delivery.
func DiagnoseConnectivity(ctx context.Context, cs kubernetes.Interface, flow ConnectivityFlow) (Result, error) {
	if flow.SourceNamespace == "" || flow.SourcePod == "" ||
		flow.DestinationNamespace == "" || flow.DestinationService == "" {
		return Result{}, fmt.Errorf("source namespace and pod, and destination namespace and service are required")
	}
	if flow.Port < 1 || flow.Port > 65535 {
		return Result{}, fmt.Errorf("destination service port must be between 1 and 65535")
	}
	if flow.Protocol == "" {
		flow.Protocol = corev1.ProtocolTCP
	}
	if flow.Protocol != corev1.ProtocolTCP &&
		flow.Protocol != corev1.ProtocolUDP &&
		flow.Protocol != corev1.ProtocolSCTP {
		return Result{}, fmt.Errorf("protocol must be TCP, UDP, or SCTP")
	}

	dnsResult, err := CheckDNS(ctx, cs)
	if err != nil {
		return Result{}, fmt.Errorf("check cluster DNS: %w", err)
	}
	if dnsResult.Verdict != VerdictOK {
		return dnsResult, nil
	}
	evidence := appendEvidenceCapped(nil, dnsResult.Evidence)
	warnings := append([]string(nil), dnsResult.Warnings...)

	serviceResult, err := CheckService(ctx, cs, flow.DestinationNamespace, flow.DestinationService, flow.Port)
	if err != nil {
		return Result{}, fmt.Errorf("check destination Service %s/%s: %w", flow.DestinationNamespace, flow.DestinationService, err)
	}
	evidence = appendEvidenceCapped(evidence, serviceResult.Evidence)
	warnings = uniqueStrings(append(warnings, serviceResult.Warnings...))
	if serviceResult.Verdict != VerdictOK {
		return connectivityHistory(serviceResult, evidence, warnings), nil
	}

	svc, err := cs.CoreV1().Services(flow.DestinationNamespace).Get(ctx, flow.DestinationService, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		result := Result{
			Verdict:      VerdictBlocked,
			FailedStep:   StepService,
			Reason:       fmt.Sprintf("Service %s/%s no longer exists.", flow.DestinationNamespace, flow.DestinationService),
			SuggestedFix: "Check the service name and namespace the client is using.",
		}
		return connectivityHistory(result, evidence, warnings), nil
	}
	if err != nil {
		return Result{}, fmt.Errorf("get destination Service %s/%s: %w", flow.DestinationNamespace, flow.DestinationService, err)
	}

	servicePort, found := servicePortForFlow(svc, flow.Port, flow.Protocol)
	if !found {
		result := Result{
			Verdict:      VerdictBlocked,
			FailedStep:   StepService,
			Reason:       fmt.Sprintf("Service %s/%s does not expose port %d/%s.", flow.DestinationNamespace, flow.DestinationService, flow.Port, flow.Protocol),
			SuggestedFix: "Connect using a port and protocol exposed by the Service, or update the Service spec.",
		}
		return connectivityHistory(result, evidence, warnings), nil
	}

	slices, err := cs.DiscoveryV1().EndpointSlices(flow.DestinationNamespace).List(ctx, metav1.ListOptions{
		LabelSelector: discoveryv1.LabelServiceName + "=" + flow.DestinationService,
	})
	if err != nil {
		return Result{}, fmt.Errorf("list EndpointSlices for Service %s/%s: %w", flow.DestinationNamespace, flow.DestinationService, err)
	}

	backendPods := make(map[string]corev1.ObjectReference)
	readyEndpoints := 0
	unresolvedEndpoints := 0
	for _, slice := range slices.Items {
		for _, endpoint := range slice.Endpoints {
			if endpoint.Conditions.Ready != nil && !*endpoint.Conditions.Ready {
				continue
			}
			readyEndpoints++
			ref := endpoint.TargetRef
			if ref == nil || ref.Kind != "Pod" || ref.Name == "" {
				unresolvedEndpoints++
				continue
			}
			namespace := ref.Namespace
			if namespace == "" {
				namespace = flow.DestinationNamespace
			}
			refKey := namespace + "/" + ref.Name
			backendPods[refKey] = corev1.ObjectReference{Kind: "Pod", Namespace: namespace, Name: ref.Name}
		}
	}
	if readyEndpoints == 0 {
		result := Result{
			Verdict:      VerdictBlocked,
			FailedStep:   StepService,
			Reason:       fmt.Sprintf("Service %s/%s currently has no ready EndpointSlice endpoints.", flow.DestinationNamespace, flow.DestinationService),
			SuggestedFix: fmt.Sprintf("Inspect the slices: kubectl get endpointslices -n %s -l %s=%s", flow.DestinationNamespace, discoveryv1.LabelServiceName, flow.DestinationService),
		}
		return connectivityHistory(result, evidence, warnings), nil
	}
	if len(backendPods) == 0 {
		result := Result{
			Verdict:      VerdictInconclusive,
			Reason:       fmt.Sprintf("Service %s/%s has ready endpoints that do not identify backing Pods, so NetworkPolicy rules cannot be evaluated.", flow.DestinationNamespace, flow.DestinationService),
			SuggestedFix: "Inspect the Service EndpointSlices and their endpoint targetRefs.",
		}
		return connectivityHistory(result, evidence, warnings), nil
	}

	refs := make([]corev1.ObjectReference, 0, len(backendPods))
	for _, ref := range backendPods {
		refs = append(refs, ref)
	}
	sort.Slice(refs, func(i, j int) bool {
		if refs[i].Namespace == refs[j].Namespace {
			return refs[i].Name < refs[j].Name
		}
		return refs[i].Namespace < refs[j].Namespace
	})

	blocked := make([]Result, 0)
	inconclusive := make([]Result, 0)
	unknownPortBackends := make([]string, 0)
	for _, ref := range refs {
		backend, err := cs.CoreV1().Pods(ref.Namespace).Get(ctx, ref.Name, metav1.GetOptions{})
		if apierrors.IsNotFound(err) {
			evidence = appendEvidenceCapped(evidence, []Evidence{{
				Kind:      "Pod",
				Namespace: ref.Namespace,
				Name:      ref.Name,
				Detail:    "referenced by a ready Service endpoint but no longer exists",
			}})
			inconclusive = append(inconclusive, Result{
				Verdict: VerdictInconclusive,
				Reason:  fmt.Sprintf("Endpoint references Pod %s/%s, but that Pod no longer exists.", ref.Namespace, ref.Name),
			})
			continue
		}
		if err != nil {
			return Result{}, fmt.Errorf("get endpoint Pod %s/%s: %w", ref.Namespace, ref.Name, err)
		}

		targetPort, ok := resolveServiceTargetPort(*servicePort, *backend)
		if !ok {
			unknownPortBackends = append(unknownPortBackends, ref.Namespace+"/"+ref.Name)
			evidence = appendEvidenceCapped(evidence, []Evidence{{
				Kind:      "Pod",
				Namespace: ref.Namespace,
				Name:      ref.Name,
				Detail:    "ready Service endpoint; targetPort could not be resolved",
			}})
			continue
		}
		policyResult, err := EvaluateNetworkPolicies(ctx, cs, NetworkPolicyFlow{
			SourceNamespace:      flow.SourceNamespace,
			SourcePod:            flow.SourcePod,
			DestinationNamespace: ref.Namespace,
			DestinationPod:       ref.Name,
			Port:                 targetPort,
			Protocol:             flow.Protocol,
		})
		if err != nil {
			return Result{}, fmt.Errorf("evaluate NetworkPolicy for endpoint Pod %s/%s: %w", ref.Namespace, ref.Name, err)
		}
		evidence = appendEvidenceCapped(evidence, policyResult.Evidence)
		warnings = uniqueStrings(append(warnings, policyResult.Warnings...))
		switch policyResult.Verdict {
		case VerdictBlocked:
			blocked = append(blocked, policyResult)
		case VerdictInconclusive:
			inconclusive = append(inconclusive, policyResult)
		}
	}

	if len(blocked) > 0 {
		warnings = addConnectivityWarnings(warnings, inconclusive, unknownPortBackends, unresolvedEndpoints)
		reason := fmt.Sprintf(
			"Traffic from %s/%s to Service %s/%s on %s port %d is blocked by NetworkPolicy for %d of %d ready backend Pod(s).",
			flow.SourceNamespace, flow.SourcePod, flow.DestinationNamespace, flow.DestinationService,
			flow.Protocol, flow.Port, len(blocked), len(backendPods),
		)
		if len(blocked) == len(backendPods) && len(inconclusive) == 0 &&
			len(unknownPortBackends) == 0 && unresolvedEndpoints == 0 {
			reason = fmt.Sprintf(
				"Traffic from %s/%s to Service %s/%s on %s port %d is blocked by NetworkPolicy for all %d ready backend Pod(s).",
				flow.SourceNamespace, flow.SourcePod, flow.DestinationNamespace, flow.DestinationService,
				flow.Protocol, flow.Port, len(backendPods),
			)
		}
		result := Result{
			Verdict:      VerdictBlocked,
			FailedStep:   StepNetworkPolicy,
			Reason:       reason,
			Evidence:     evidence,
			Warnings:     warnings,
			SuggestedFix: blocked[0].SuggestedFix,
		}
		return result, nil
	}

	if len(inconclusive) > 0 || len(unknownPortBackends) > 0 || unresolvedEndpoints > 0 {
		warnings = addConnectivityWarnings(warnings, inconclusive, unknownPortBackends, unresolvedEndpoints)
		reason := fmt.Sprintf(
			"NetworkPolicy evaluation for traffic from %s/%s to Service %s/%s on %s port %d is inconclusive.",
			flow.SourceNamespace, flow.SourcePod, flow.DestinationNamespace, flow.DestinationService,
			flow.Protocol, flow.Port,
		)
		suggestedFix := "Inspect the Service EndpointSlices and ensure each ready endpoint identifies a Pod with a resolvable targetPort."
		if len(inconclusive) > 0 {
			reason = inconclusive[0].Reason
			if inconclusive[0].SuggestedFix != "" {
				suggestedFix = inconclusive[0].SuggestedFix
			}
		}
		return Result{
			Verdict:      VerdictInconclusive,
			Reason:       reason,
			Evidence:     evidence,
			Warnings:     warnings,
			SuggestedFix: suggestedFix,
		}, nil
	}

	return Result{
		Verdict:  VerdictOK,
		Reason:   fmt.Sprintf("Traffic from %s/%s to Service %s/%s on %s port %d is allowed by the checked DNS, Service, and standard NetworkPolicy checks.", flow.SourceNamespace, flow.SourcePod, flow.DestinationNamespace, flow.DestinationService, flow.Protocol, flow.Port),
		Evidence: evidence,
		Warnings: warnings,
	}, nil
}

func servicePortForFlow(svc *corev1.Service, port int, protocol corev1.Protocol) (*corev1.ServicePort, bool) {
	for i := range svc.Spec.Ports {
		servicePort := &svc.Spec.Ports[i]
		if int(servicePort.Port) == port && serviceProtocol(*servicePort) == protocol {
			return servicePort, true
		}
	}
	return nil, false
}

func resolveServiceTargetPort(servicePort corev1.ServicePort, pod corev1.Pod) (int, bool) {
	if servicePort.TargetPort.Type == intstr.String {
		for _, container := range pod.Spec.Containers {
			for _, port := range container.Ports {
				containerProtocol := port.Protocol
				if containerProtocol == "" {
					containerProtocol = corev1.ProtocolTCP
				}
				if port.Name == servicePort.TargetPort.StrVal && containerProtocol == serviceProtocol(servicePort) {
					return int(port.ContainerPort), true
				}
			}
		}
		return 0, false
	}

	targetPort := servicePort.TargetPort.IntValue()
	if targetPort == 0 {
		targetPort = int(servicePort.Port)
	}
	return targetPort, targetPort > 0 && targetPort <= 65535
}

func serviceProtocol(servicePort corev1.ServicePort) corev1.Protocol {
	if servicePort.Protocol == "" {
		return corev1.ProtocolTCP
	}
	return servicePort.Protocol
}

func connectivityHistory(result Result, evidence []Evidence, warnings []string) Result {
	result.Evidence = appendEvidenceCapped(evidence, result.Evidence)
	result.Warnings = uniqueStrings(append(warnings, result.Warnings...))
	return result
}

func appendEvidenceCapped(dst, src []Evidence) []Evidence {
	seen := make(map[Evidence]bool, len(dst)+len(src))
	for _, item := range dst {
		seen[item] = true
	}
	for _, item := range src {
		if len(dst) >= maxEvidence {
			break
		}
		if !seen[item] {
			dst = append(dst, item)
			seen[item] = true
		}
	}
	return dst
}

func addConnectivityWarnings(warnings []string, inconclusive []Result, unknownPorts []string, unresolvedEndpoints int) []string {
	for _, result := range inconclusive {
		if result.Reason != "" {
			warnings = append(warnings, result.Reason)
		}
	}
	if len(unknownPorts) > 0 {
		warnings = append(warnings, fmt.Sprintf("Could not resolve the Service targetPort for endpoint Pod(s): %s.", strings.Join(unknownPorts, ", ")))
	}
	if unresolvedEndpoints > 0 {
		warnings = append(warnings, fmt.Sprintf("%d ready endpoint(s) do not identify a backing Pod.", unresolvedEndpoints))
	}
	return uniqueStrings(warnings)
}

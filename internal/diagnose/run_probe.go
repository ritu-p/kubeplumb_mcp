package diagnose

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
)

const (
	// DefaultRunProbeTimeoutSeconds is the connection timeout used when omitted.
	DefaultRunProbeTimeoutSeconds = 5
	// MaxRunProbeTimeoutSeconds caps each ephemeral-container connection attempt.
	MaxRunProbeTimeoutSeconds = 30
	runProbeStartupTimeout        = 60 * time.Second
	runProbePollInterval          = 250 * time.Millisecond
	runProbeImage                 = "busybox:1.36.1"
)

// RunProbeFlow identifies a source Pod, in-cluster Service, and explicit approval.
type RunProbeFlow struct {
	SourceNamespace      string
	SourcePod            string
	DestinationNamespace string
	DestinationService   string
	Port                 int
	TimeoutSeconds       int
	Approved             bool
}

// RunProbe adds an approved, fixed-command ephemeral container to a running Pod
// and attempts one TCP connection to an in-cluster Service. It checks:
//   - that explicit approval and valid source, destination, port, and timeout are provided;
//   - that the Service exposes the requested TCP port and has a supported IPv4 ClusterIP;
//   - that the source Pod exists and is running;
//   - whether a TCP connection can be established from the source Pod to the Service.
//
// The probe does not send application data or identify why a connection failed.
func RunProbe(ctx context.Context, cs kubernetes.Interface, flow RunProbeFlow) (Result, error) {
	if !flow.Approved {
		return Result{}, fmt.Errorf("run_probe requires explicit approval (approved must be true)")
	}
	if flow.SourceNamespace == "" || flow.SourcePod == "" ||
		flow.DestinationNamespace == "" || flow.DestinationService == "" {
		return Result{}, fmt.Errorf("source namespace and pod, and destination namespace and service are required")
	}
	if flow.Port < 1 || flow.Port > 65535 {
		return Result{}, fmt.Errorf("destination Service TCP port must be between 1 and 65535")
	}
	if flow.TimeoutSeconds == 0 {
		flow.TimeoutSeconds = DefaultRunProbeTimeoutSeconds
	}
	if flow.TimeoutSeconds < 1 || flow.TimeoutSeconds > MaxRunProbeTimeoutSeconds {
		return Result{}, fmt.Errorf("timeout seconds must be between 1 and %d", MaxRunProbeTimeoutSeconds)
	}
	if cs == nil {
		return Result{}, fmt.Errorf("Kubernetes client is required")
	}

	svc, err := cs.CoreV1().Services(flow.DestinationNamespace).Get(ctx, flow.DestinationService, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		return Result{
			Verdict:      VerdictBlocked,
			FailedStep:   StepService,
			Reason:       fmt.Sprintf("Service %s/%s does not exist.", flow.DestinationNamespace, flow.DestinationService),
			SuggestedFix: "Check the destination Service name and namespace.",
		}, nil
	}
	if err != nil {
		return Result{}, fmt.Errorf("get destination Service %s/%s: %w", flow.DestinationNamespace, flow.DestinationService, err)
	}

	servicePort, found := servicePortForFlow(svc, flow.Port, corev1.ProtocolTCP)
	if !found {
		return Result{
			Verdict:      VerdictBlocked,
			FailedStep:   StepService,
			Reason:       fmt.Sprintf("Service %s/%s does not expose TCP port %d.", flow.DestinationNamespace, flow.DestinationService, flow.Port),
			SuggestedFix: "Choose a TCP port exposed by the destination Service.",
		}, nil
	}
	if svc.Spec.Type == corev1.ServiceTypeExternalName || svc.Spec.ClusterIP == corev1.ClusterIPNone {
		return runProbeInconclusive(
			fmt.Sprintf("Service %s/%s has no ClusterIP to probe; ExternalName and headless Services are unsupported.", flow.DestinationNamespace, flow.DestinationService),
			nil,
		), nil
	}
	targetIP := net.ParseIP(svc.Spec.ClusterIP)
	if targetIP == nil || targetIP.To4() == nil {
		return runProbeInconclusive(
			fmt.Sprintf("Service %s/%s does not have a supported IPv4 ClusterIP.", flow.DestinationNamespace, flow.DestinationService),
			nil,
		), nil
	}

	pod, err := cs.CoreV1().Pods(flow.SourceNamespace).Get(ctx, flow.SourcePod, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		return runProbeInconclusive(
			fmt.Sprintf("Source Pod %s/%s does not exist.", flow.SourceNamespace, flow.SourcePod),
			nil,
		), nil
	}
	if err != nil {
		return Result{}, fmt.Errorf("get source Pod %s/%s: %w", flow.SourceNamespace, flow.SourcePod, err)
	}
	if pod.Status.Phase != corev1.PodRunning || pod.DeletionTimestamp != nil {
		return runProbeInconclusive(
			fmt.Sprintf("Source Pod %s/%s is not running and available for an ephemeral container.", flow.SourceNamespace, flow.SourcePod),
			[]Evidence{{Kind: "Pod", Namespace: flow.SourceNamespace, Name: flow.SourcePod}},
		), nil
	}

	name, err := newRunProbeContainerName()
	if err != nil {
		return Result{}, fmt.Errorf("generate ephemeral container name: %w", err)
	}
	evidence := []Evidence{
		{
			Kind:      "Pod",
			Namespace: flow.SourceNamespace,
			Name:      flow.SourcePod,
			Detail:    "source Pod where the ephemeral probe shares the network namespace",
		},
		{
			Kind:      "Service",
			Namespace: flow.DestinationNamespace,
			Name:      flow.DestinationService,
			Detail:    fmt.Sprintf("ClusterIP %s, TCP port %d", svc.Spec.ClusterIP, servicePort.Port),
		},
		{
			Kind:      "EphemeralContainer",
			Namespace: flow.SourceNamespace,
			Name:      name,
			Detail:    "fixed BusyBox TCP connection probe",
		},
	}

	updated := pod.DeepCopy()
	updated.Spec.EphemeralContainers = append(updated.Spec.EphemeralContainers, corev1.EphemeralContainer{
		EphemeralContainerCommon: corev1.EphemeralContainerCommon{
			Name:            name,
			Image:           runProbeImage,
			ImagePullPolicy: corev1.PullIfNotPresent,
			Command: []string{
				"/bin/sh", "-c", runProbeScript, "kubeplumb-run-probe",
				svc.Spec.ClusterIP,
				strconv.Itoa(int(servicePort.Port)),
				strconv.Itoa(flow.TimeoutSeconds),
			},
			SecurityContext: &corev1.SecurityContext{
				AllowPrivilegeEscalation: boolPointer(false),
				RunAsNonRoot:             boolPointer(true),
				RunAsUser:                int64Pointer(10001),
				ReadOnlyRootFilesystem:   boolPointer(true),
				Capabilities:             &corev1.Capabilities{Drop: []corev1.Capability{"ALL"}},
			},
		},
	})
	if _, err := cs.CoreV1().Pods(flow.SourceNamespace).UpdateEphemeralContainers(ctx, flow.SourcePod, updated, metav1.UpdateOptions{}); err != nil {
		return Result{}, fmt.Errorf("add approved ephemeral probe container to Pod %s/%s: %w", flow.SourceNamespace, flow.SourcePod, err)
	}

	waitCtx, cancel := context.WithTimeout(ctx, runProbeStartupTimeout+time.Duration(flow.TimeoutSeconds)*time.Second)
	defer cancel()
	status, err := waitForRunProbeContainer(waitCtx, cs, flow.SourceNamespace, flow.SourcePod, name)
	if err != nil {
		return Result{}, err
	}
	if status.State.Terminated == nil {
		return Result{}, fmt.Errorf("ephemeral probe container %s/%s terminated without a termination state", flow.SourceNamespace, name)
	}

	logs, err := cs.CoreV1().Pods(flow.SourceNamespace).GetLogs(flow.SourcePod, &corev1.PodLogOptions{Container: name}).Do(waitCtx).Raw()
	if err != nil {
		return Result{}, fmt.Errorf("read logs for ephemeral probe container %s/%s: %w", flow.SourceNamespace, name, err)
	}
	if status.State.Terminated.ExitCode != 0 {
		return runProbeInconclusive(
			fmt.Sprintf("Ephemeral probe container exited with status %d before completing its TCP check.", status.State.Terminated.ExitCode),
			evidence,
		), nil
	}
	return interpretRunProbeOutput(string(logs), flow.TimeoutSeconds, evidence)
}

const runProbeScript = `if ! command -v nc >/dev/null 2>&1; then
	echo "UNSUPPORTED missing nc"
	exit 0
fi
if nc -n -z -w "$3" "$1" "$2" >/dev/null 2>&1; then
	echo CONNECTED
else
	status=$?
	echo "FAILED $status"
fi`

func waitForRunProbeContainer(
	ctx context.Context,
	cs kubernetes.Interface,
	namespace string,
	podName string,
	containerName string,
) (corev1.ContainerStatus, error) {
	ticker := time.NewTicker(runProbePollInterval)
	defer ticker.Stop()

	for {
		pod, err := cs.CoreV1().Pods(namespace).Get(ctx, podName, metav1.GetOptions{})
		if err != nil {
			return corev1.ContainerStatus{}, fmt.Errorf("wait for ephemeral probe container %s/%s: %w", namespace, containerName, err)
		}
		for _, status := range pod.Status.EphemeralContainerStatuses {
			if status.Name != containerName {
				continue
			}
			if status.State.Terminated != nil {
				return status, nil
			}
			if waiting := status.State.Waiting; waiting != nil && isProbeContainerStartFailure(waiting.Reason) {
				return corev1.ContainerStatus{}, fmt.Errorf(
					"ephemeral probe container %s/%s could not start: %s: %s",
					namespace, containerName, waiting.Reason, waiting.Message,
				)
			}
		}

		select {
		case <-ctx.Done():
			return corev1.ContainerStatus{}, fmt.Errorf("wait for ephemeral probe container %s/%s: %w", namespace, containerName, ctx.Err())
		case <-ticker.C:
		}
	}
}

func isProbeContainerStartFailure(reason string) bool {
	switch reason {
	case "CreateContainerConfigError", "CreateContainerError", "ErrImagePull",
		"ImagePullBackOff", "InvalidImageName", "RunContainerError":
		return true
	default:
		return false
	}
}

func newRunProbeContainerName() (string, error) {
	var suffix [5]byte
	if _, err := rand.Read(suffix[:]); err != nil {
		return "", err
	}
	return "kubeplumb-probe-" + hex.EncodeToString(suffix[:]), nil
}

func interpretRunProbeOutput(output string, timeout int, evidence []Evidence) (Result, error) {
	fields := strings.Fields(output)
	if len(fields) == 0 {
		return Result{}, fmt.Errorf("ephemeral probe returned no status")
	}
	switch fields[0] {
	case "CONNECTED":
		return Result{
			Verdict:  VerdictOK,
			Reason:   "A TCP connection from the source Pod to the destination Service was established.",
			Evidence: evidence,
		}, nil
	case "FAILED":
		detail := "the TCP connection was not established"
		if len(fields) > 1 {
			detail += " (netcat exit status " + fields[1] + ")"
		}
		return runProbeInconclusive(
			fmt.Sprintf("%s within %d seconds; the probe cannot identify which network layer caused the failure.", detail, timeout),
			evidence,
		), nil
	case "UNSUPPORTED":
		return runProbeInconclusive(
			"The probe image cannot run the required connection test: "+strings.Join(fields[1:], " "),
			evidence,
		), nil
	default:
		return Result{}, fmt.Errorf("ephemeral probe returned unknown status %q", fields[0])
	}
}

func runProbeInconclusive(reason string, evidence []Evidence) Result {
	return Result{
		Verdict:      VerdictInconclusive,
		Reason:       reason,
		Evidence:     evidence,
		SuggestedFix: "Check that the source Pod is running, the Service has ready endpoints, and NetworkPolicy or CNI rules permit the TCP flow.",
	}
}

func boolPointer(value bool) *bool {
	return &value
}

func int64Pointer(value int64) *int64 {
	return &value
}

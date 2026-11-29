package diagnose

import (
	"bytes"
	"context"
	"crypto/rand"
	"fmt"
	"math/big"
	"net"
	"strconv"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/remotecommand"
)

const (
	// DefaultIdleTimeoutObservationSeconds is the default observation window.
	DefaultIdleTimeoutObservationSeconds = 60
	// MaxIdleTimeoutObservationSeconds caps any requested observation window.
	MaxIdleTimeoutObservationSeconds    = 60
	idleTimeoutConnectionTimeoutSeconds = 5
	idleTimeoutExecGraceSeconds         = 10
	idleTimeoutStderrLimit              = 16 * 1024
)

// IdleTimeoutFlow selects a source container and an in-cluster Service TCP port.
type IdleTimeoutFlow struct {
	SourceNamespace      string
	SourcePod            string
	Container            string
	DestinationNamespace string
	DestinationService   string
	Port                 int
	MaxWaitSeconds       int
}

// DetectIdleTimeout opens a TCP connection from a running source container to a
// Service ClusterIP and observes it for at most one minute.
func DetectIdleTimeout(
	ctx context.Context,
	cs kubernetes.Interface,
	restConfig *rest.Config,
	flow IdleTimeoutFlow,
) (Result, error) {
	if flow.SourceNamespace == "" || flow.SourcePod == "" ||
		flow.DestinationNamespace == "" || flow.DestinationService == "" {
		return Result{}, fmt.Errorf("source namespace and pod, and destination namespace and service are required")
	}
	if flow.Port < 1 || flow.Port > 65535 {
		return Result{}, fmt.Errorf("destination Service port must be between 1 and 65535")
	}
	if flow.MaxWaitSeconds == 0 {
		flow.MaxWaitSeconds = DefaultIdleTimeoutObservationSeconds
	}
	if flow.MaxWaitSeconds < 1 || flow.MaxWaitSeconds > MaxIdleTimeoutObservationSeconds {
		return Result{}, fmt.Errorf("max wait seconds must be between 1 and %d", MaxIdleTimeoutObservationSeconds)
	}
	if cs == nil {
		return Result{}, fmt.Errorf("Kubernetes client is required")
	}
	if restConfig == nil {
		return Result{}, fmt.Errorf("Kubernetes REST config is required for pod exec")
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
		return idleTimeoutInconclusive(
			fmt.Sprintf("Service %s/%s has no ClusterIP to probe; ExternalName and headless Services are unsupported.", flow.DestinationNamespace, flow.DestinationService),
			nil,
		), nil
	}
	targetIP := net.ParseIP(svc.Spec.ClusterIP)
	if targetIP == nil || targetIP.To4() == nil {
		return idleTimeoutInconclusive(
			fmt.Sprintf("Service %s/%s does not have a supported IPv4 ClusterIP.", flow.DestinationNamespace, flow.DestinationService),
			nil,
		), nil
	}

	pod, err := cs.CoreV1().Pods(flow.SourceNamespace).Get(ctx, flow.SourcePod, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		return idleTimeoutInconclusive(
			fmt.Sprintf("Source Pod %s/%s does not exist, so the connection could not be started.", flow.SourceNamespace, flow.SourcePod),
			nil,
		), nil
	}
	if err != nil {
		return Result{}, fmt.Errorf("get source Pod %s/%s: %w", flow.SourceNamespace, flow.SourcePod, err)
	}
	if pod.Status.Phase != corev1.PodRunning || pod.DeletionTimestamp != nil {
		return idleTimeoutInconclusive(
			fmt.Sprintf("Source Pod %s/%s is not running and available for exec.", flow.SourceNamespace, flow.SourcePod),
			nil,
		), nil
	}

	containerName, containerRunning := selectRunningContainer(pod, flow.Container)
	if !containerRunning {
		return idleTimeoutInconclusive(
			fmt.Sprintf("No running container matching %q was found in source Pod %s/%s.", flow.Container, flow.SourceNamespace, flow.SourcePod),
			nil,
		), nil
	}

	sourcePort, err := idleTimeoutSourcePort()
	if err != nil {
		return Result{}, fmt.Errorf("choose a local TCP source port: %w", err)
	}
	sourcePortHex := fmt.Sprintf("%04X", sourcePort)

	execCtx, cancel := context.WithTimeout(ctx, time.Duration(
		flow.MaxWaitSeconds+idleTimeoutConnectionTimeoutSeconds+idleTimeoutExecGraceSeconds,
	)*time.Second)
	defer cancel()
	request := cs.CoreV1().RESTClient().Post().
		Resource("pods").
		Name(pod.Name).
		Namespace(pod.Namespace).
		SubResource("exec").
		VersionedParams(&corev1.PodExecOptions{
			Container: containerName,
			Command: []string{
				"sh", "-c", idleTimeoutProbeScript, "kubeplumb-idle-timeout",
				svc.Spec.ClusterIP,
				strconv.Itoa(int(servicePort.Port)),
				strconv.Itoa(sourcePort),
				strconv.Itoa(flow.MaxWaitSeconds),
				sourcePortHex,
				strconv.Itoa(idleTimeoutConnectionTimeoutSeconds),
			},
			Stdout: true,
			Stderr: true,
			TTY:    false,
		}, scheme.ParameterCodec)
	executor, err := remotecommand.NewSPDYExecutor(restConfig, "POST", request.URL())
	if err != nil {
		return Result{}, fmt.Errorf("create exec stream for source Pod %s/%s: %w", flow.SourceNamespace, flow.SourcePod, err)
	}

	var stdout bytes.Buffer
	stderr := &limitedBuffer{limit: idleTimeoutStderrLimit}
	streamErr := executor.StreamWithContext(execCtx, remotecommand.StreamOptions{
		Stdout: &stdout,
		Stderr: stderr,
		Tty:    false,
	})
	if streamErr != nil && execCtx.Err() != nil {
		return Result{}, fmt.Errorf("idle-timeout probe exec in Pod %s/%s did not complete within %d seconds: %w",
			flow.SourceNamespace, flow.SourcePod,
			flow.MaxWaitSeconds+idleTimeoutConnectionTimeoutSeconds+idleTimeoutExecGraceSeconds, execCtx.Err())
	}

	evidence := []Evidence{
		{
			Kind:      "Pod",
			Namespace: flow.SourceNamespace,
			Name:      flow.SourcePod,
			Detail:    "TCP connection probe executed in container " + containerName,
		},
		{
			Kind:      "Service",
			Namespace: flow.DestinationNamespace,
			Name:      flow.DestinationService,
			Detail:    fmt.Sprintf("ClusterIP %s, TCP port %d", svc.Spec.ClusterIP, servicePort.Port),
		},
	}
	result, err := interpretIdleTimeoutOutput(stdout.String(), flow.MaxWaitSeconds, evidence)
	if err != nil {
		if streamErr != nil {
			return Result{}, fmt.Errorf("run idle-timeout probe in Pod %s/%s: %w (stderr: %s)", flow.SourceNamespace, flow.SourcePod, streamErr, trimmedDiagnostic(stderr.String()))
		}
		return Result{}, fmt.Errorf("read idle-timeout probe output from Pod %s/%s: %w (stderr: %s)", flow.SourceNamespace, flow.SourcePod, err, trimmedDiagnostic(stderr.String()))
	}
	if diagnostic := trimmedDiagnostic(stderr.String()); diagnostic != "" {
		result.Warnings = append(result.Warnings, "Probe stderr: "+diagnostic)
	}
	return result, nil
}

const idleTimeoutProbeScript = `for required in nc awk sleep mkfifo; do
	if ! command -v "$required" >/dev/null 2>&1; then
		echo "UNSUPPORTED missing command: $required"
		exit 0
	fi
done
if [ ! -r /proc/net/tcp ] || [ ! -r /proc/uptime ]; then
	echo "UNSUPPORTED /proc/net/tcp or /proc/uptime is unavailable"
	exit 0
fi
find_state() {
	awk -v lp="$1" '
		NR > 1 {
			split($2, local, ":")
			if (toupper(local[2]) == toupper(lp)) {
				print $4
				exit
			}
		}' /proc/net/tcp
}
uptime() { awk 'NR == 1 { print $1 }' /proc/uptime; }
elapsed_since() { awk -v start="$1" 'NR == 1 { printf "%.2f", $1 - start }' /proc/uptime; }
started=$(uptime)
connected_at=
# The Service ClusterIP is DNATed, so identify this probe by its unique source port.
if [ -n "$(find_state "$5")" ]; then
	echo "NO_CONNECTION 0 source-port-in-use"
	exit 0
fi
fifo="/tmp/kubeplumb-idle-$$"
if ! mkfifo "$fifo" 2>/dev/null; then
	echo "UNSUPPORTED could not create a temporary FIFO in /tmp"
	exit 0
fi
sleep "$(($4 + $6 + 10))" > "$fifo" &
keepalive_pid=$!
nc -n -p "$3" "$1" "$2" < "$fifo" >/dev/null &
nc_pid=$!
cleanup() {
	kill "$nc_pid" "$keepalive_pid" 2>/dev/null
	wait "$nc_pid" 2>/dev/null
	wait "$keepalive_pid" 2>/dev/null
	rm -f "$fifo"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
while :; do
	if [ -n "$connected_at" ]; then
		elapsed=$(elapsed_since "$connected_at")
		if [ "$(awk -v elapsed="$elapsed" -v maximum="$4" 'BEGIN { print (elapsed >= maximum) ? 1 : 0 }')" = "1" ]; then
			echo "OPEN $4"
			exit 0
		fi
	else
		elapsed=$(elapsed_since "$started")
		if [ "$(awk -v elapsed="$elapsed" -v maximum="$6" 'BEGIN { print (elapsed >= maximum) ? 1 : 0 }')" = "1" ]; then
			echo "NO_CONNECTION $6 timeout"
			exit 0
		fi
	fi
	state=$(find_state "$5")
	now=$(uptime)
	if [ "$state" = "01" ] && [ -z "$connected_at" ]; then
		connected_at=$now
	fi
	case "$state" in
		08|05|06)
			if [ -z "$connected_at" ]; then
				connected_at=$started
			fi
			;;
	esac
	if [ -n "$connected_at" ]; then
		elapsed=$(elapsed_since "$connected_at")
		case "$state" in
			08|05|06)
				echo "CLOSED $elapsed"
				exit 0
				;;
		esac
		if [ -z "$state" ]; then
			echo "CLOSED $elapsed"
			exit 0
		fi
	else
		elapsed=$(elapsed_since "$started")
		process_state=$(awk '{print $3}' "/proc/$nc_pid/stat" 2>/dev/null)
		if [ -z "$process_state" ] || [ "$process_state" = "Z" ]; then
			wait "$nc_pid" 2>/dev/null
			nc_status=$?
			echo "NO_CONNECTION $elapsed $nc_status"
			exit 0
		fi
	fi
	sleep 0.05
done`

func selectRunningContainer(pod *corev1.Pod, requested string) (string, bool) {
	if requested == "" {
		requested = pod.Annotations["kubectl.kubernetes.io/default-container"]
		if requested == "" && len(pod.Spec.Containers) > 0 {
			requested = pod.Spec.Containers[0].Name
		}
	}
	declared := false
	for _, container := range pod.Spec.Containers {
		if container.Name == requested {
			declared = true
			break
		}
	}
	if !declared {
		return "", false
	}
	for _, status := range pod.Status.ContainerStatuses {
		if status.Name == requested {
			return requested, status.State.Running != nil
		}
	}
	return "", false
}

func idleTimeoutSourcePort() (int, error) {
	offset, err := rand.Int(rand.Reader, big.NewInt(20000))
	if err != nil {
		return 0, err
	}
	return 40000 + int(offset.Int64()), nil
}

func interpretIdleTimeoutOutput(output string, limit int, evidence []Evidence) (Result, error) {
	fields := strings.Fields(output)
	if len(fields) == 0 {
		return Result{}, fmt.Errorf("probe returned no status")
	}
	if fields[0] == "UNSUPPORTED" {
		return idleTimeoutInconclusive("The source container cannot run the required bounded TCP probe: "+strings.Join(fields[1:], " "), evidence), nil
	}
	if len(fields) < 2 {
		return Result{}, fmt.Errorf("probe returned malformed status %q", output)
	}
	elapsed, err := strconv.ParseFloat(fields[1], 64)
	if err != nil || elapsed < 0 {
		return Result{}, fmt.Errorf("probe returned invalid elapsed time %q", fields[1])
	}
	measurement := &IdleTimeoutMeasurement{
		ElapsedSeconds:          elapsed,
		ObservationLimitSeconds: limit,
	}
	switch fields[0] {
	case "CLOSED":
		measurement.ConnectionEstablished = true
		measurement.ConnectionClosed = true
		return Result{
			Verdict:     VerdictOK,
			Reason:      fmt.Sprintf("The TCP connection was established and then closed after %.2f seconds. This measurement does not identify which component closed it.", elapsed),
			Evidence:    evidence,
			Measurement: measurement,
		}, nil
	case "OPEN":
		measurement.ConnectionEstablished = true
		return Result{
			Verdict:     VerdictOK,
			Reason:      fmt.Sprintf("The TCP connection remained open for %.2f seconds; no idle close was observed within the observation limit.", elapsed),
			Evidence:    evidence,
			Measurement: measurement,
		}, nil
	case "NO_CONNECTION":
		detail := "the TCP connection could not be established"
		if len(fields) > 2 {
			detail += " (probe status: " + strings.Join(fields[2:], " ") + ")"
		}
		return idleTimeoutInconclusive(
			fmt.Sprintf("%s within %.2f seconds, so no idle-timeout measurement was made.", detail, elapsed),
			evidence,
		), nil
	default:
		return Result{}, fmt.Errorf("probe returned unknown status %q", fields[0])
	}
}

func idleTimeoutInconclusive(reason string, evidence []Evidence) Result {
	return Result{
		Verdict:      VerdictInconclusive,
		Reason:       reason,
		Evidence:     evidence,
		SuggestedFix: "Ensure the source Pod is running and can reach the Service, and that its container provides sh, BusyBox-compatible nc, awk, sleep, mkfifo, writable /tmp, and /proc TCP state.",
	}
}

func trimmedDiagnostic(text string) string {
	lines := strings.Split(strings.TrimSpace(text), "\n")
	filtered := lines[:0]
	for _, line := range lines {
		if strings.TrimSpace(line) != "punt!" {
			filtered = append(filtered, line)
		}
	}
	text = strings.TrimSpace(strings.Join(filtered, "\n"))
	if len(text) > 1024 {
		return text[:1024] + " (truncated)"
	}
	return text
}

type limitedBuffer struct {
	buffer bytes.Buffer
	limit  int
}

func (b *limitedBuffer) Write(data []byte) (int, error) {
	n := len(data)
	if remaining := b.limit - b.buffer.Len(); remaining > 0 {
		if len(data) > remaining {
			data = data[:remaining]
		}
		_, _ = b.buffer.Write(data)
	}
	return n, nil
}

func (b *limitedBuffer) String() string {
	return b.buffer.String()
}

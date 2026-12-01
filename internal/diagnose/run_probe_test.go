package diagnose

import (
	"context"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"
)

func TestRunProbeRequiresExplicitApproval(t *testing.T) {
	_, err := RunProbe(context.Background(), nil, RunProbeFlow{})
	if err == nil || !strings.Contains(err.Error(), "explicit approval") {
		t.Fatalf("error = %v, want explicit approval requirement", err)
	}
}

func TestRunProbeValidatesTimeout(t *testing.T) {
	_, err := RunProbe(context.Background(), nil, RunProbeFlow{
		SourceNamespace:      "shop",
		SourcePod:            "client",
		DestinationNamespace: "shop",
		DestinationService:   "web",
		Port:                 80,
		TimeoutSeconds:       MaxRunProbeTimeoutSeconds + 1,
		Approved:             true,
	})
	if err == nil || !strings.Contains(err.Error(), "between 1 and 30") {
		t.Fatalf("error = %v, want timeout range validation", err)
	}
}

func TestRunProbeRequiresTCPServicePort(t *testing.T) {
	svc := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: "web"},
		Spec: corev1.ServiceSpec{
			ClusterIP: "10.0.0.20",
			Ports:     []corev1.ServicePort{{Port: 80, Protocol: corev1.ProtocolUDP}},
		},
	}
	cs := fake.NewSimpleClientset(svc)

	result, err := RunProbe(context.Background(), cs, RunProbeFlow{
		SourceNamespace:      "shop",
		SourcePod:            "client",
		DestinationNamespace: "shop",
		DestinationService:   "web",
		Port:                 80,
		Approved:             true,
	})
	if err != nil {
		t.Fatalf("RunProbe returned error: %v", err)
	}
	if result.Verdict != VerdictBlocked || result.FailedStep != StepService {
		t.Fatalf("result = %#v, want blocked at service", result)
	}
}

func TestRunProbeRejectsHeadlessService(t *testing.T) {
	svc := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: "web"},
		Spec: corev1.ServiceSpec{
			ClusterIP: corev1.ClusterIPNone,
			Ports:     []corev1.ServicePort{{Port: 80, Protocol: corev1.ProtocolTCP}},
		},
	}
	cs := fake.NewSimpleClientset(svc)

	result, err := RunProbe(context.Background(), cs, RunProbeFlow{
		SourceNamespace:      "shop",
		SourcePod:            "client",
		DestinationNamespace: "shop",
		DestinationService:   "web",
		Port:                 80,
		Approved:             true,
	})
	if err != nil {
		t.Fatalf("RunProbe returned error: %v", err)
	}
	if result.Verdict != VerdictInconclusive || !strings.Contains(result.Reason, "headless") {
		t.Fatalf("result = %#v, want inconclusive for headless Service", result)
	}
}

func TestInterpretRunProbeOutput(t *testing.T) {
	tests := []struct {
		name        string
		output      string
		wantVerdict string
		wantReason  string
	}{
		{
			name:        "connected",
			output:      "CONNECTED",
			wantVerdict: VerdictOK,
			wantReason:  "was established",
		},
		{
			name:        "connection failed",
			output:      "FAILED 1",
			wantVerdict: VerdictInconclusive,
			wantReason:  "netcat exit status 1",
		},
		{
			name:        "probe unsupported",
			output:      "UNSUPPORTED missing nc",
			wantVerdict: VerdictInconclusive,
			wantReason:  "missing nc",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			result, err := interpretRunProbeOutput(tc.output, 5, nil)
			if err != nil {
				t.Fatalf("interpretRunProbeOutput returned error: %v", err)
			}
			if result.Verdict != tc.wantVerdict || !strings.Contains(result.Reason, tc.wantReason) {
				t.Fatalf("result = %#v, want verdict %q and reason containing %q", result, tc.wantVerdict, tc.wantReason)
			}
		})
	}
}

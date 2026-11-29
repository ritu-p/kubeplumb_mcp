package diagnose

import (
	"context"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"
	"k8s.io/client-go/rest"
)

func TestDetectIdleTimeoutValidation(t *testing.T) {
	tests := []struct {
		name string
		flow IdleTimeoutFlow
		want string
	}{
		{
			name: "missing source",
			flow: IdleTimeoutFlow{DestinationNamespace: "shop", DestinationService: "web", Port: 80},
			want: "source namespace and pod",
		},
		{
			name: "invalid service port",
			flow: IdleTimeoutFlow{SourceNamespace: "shop", SourcePod: "client", DestinationNamespace: "shop", DestinationService: "web", Port: 0},
			want: "Service port",
		},
		{
			name: "observation limit over cap",
			flow: IdleTimeoutFlow{SourceNamespace: "shop", SourcePod: "client", DestinationNamespace: "shop", DestinationService: "web", Port: 80, MaxWaitSeconds: 61},
			want: "between 1 and 60",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := DetectIdleTimeout(context.Background(), nil, nil, tc.flow)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %v, want it to contain %q", err, tc.want)
			}
		})
	}
}

func TestDetectIdleTimeoutRequiresTCPServicePort(t *testing.T) {
	svc := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: "web"},
		Spec: corev1.ServiceSpec{
			ClusterIP: "10.0.0.20",
			Ports:     []corev1.ServicePort{{Port: 80, Protocol: corev1.ProtocolUDP}},
		},
	}
	cs := fake.NewSimpleClientset(svc)

	result, err := DetectIdleTimeout(context.Background(), cs, &rest.Config{}, IdleTimeoutFlow{
		SourceNamespace:      "shop",
		SourcePod:            "client",
		DestinationNamespace: "shop",
		DestinationService:   "web",
		Port:                 80,
	})
	if err != nil {
		t.Fatalf("DetectIdleTimeout returned error: %v", err)
	}
	if result.Verdict != VerdictBlocked || result.FailedStep != StepService {
		t.Fatalf("result = %#v, want blocked at service", result)
	}
}

func TestDetectIdleTimeoutRejectsHeadlessService(t *testing.T) {
	svc := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: "web"},
		Spec: corev1.ServiceSpec{
			ClusterIP: corev1.ClusterIPNone,
			Ports:     []corev1.ServicePort{{Port: 80, Protocol: corev1.ProtocolTCP}},
		},
	}
	cs := fake.NewSimpleClientset(svc)

	result, err := DetectIdleTimeout(context.Background(), cs, &rest.Config{}, IdleTimeoutFlow{
		SourceNamespace:      "shop",
		SourcePod:            "client",
		DestinationNamespace: "shop",
		DestinationService:   "web",
		Port:                 80,
	})
	if err != nil {
		t.Fatalf("DetectIdleTimeout returned error: %v", err)
	}
	if result.Verdict != VerdictInconclusive || !strings.Contains(result.Reason, "headless") {
		t.Fatalf("result = %#v, want inconclusive for headless Service", result)
	}
}

func TestInterpretIdleTimeoutOutput(t *testing.T) {
	tests := []struct {
		name            string
		output          string
		wantVerdict     string
		wantEstablished bool
		wantClosed      bool
		wantReason      string
	}{
		{
			name:            "closed connection",
			output:          "CLOSED 12.34",
			wantVerdict:     VerdictOK,
			wantEstablished: true,
			wantClosed:      true,
			wantReason:      "closed after 12.34 seconds",
		},
		{
			name:            "open through observation limit",
			output:          "OPEN 60.00",
			wantVerdict:     VerdictOK,
			wantEstablished: true,
			wantReason:      "no idle close was observed",
		},
		{
			name:        "connection not established",
			output:      "NO_CONNECTION 3.21 timeout",
			wantVerdict: VerdictInconclusive,
			wantReason:  "could not be established",
		},
		{
			name:        "probe unsupported",
			output:      "UNSUPPORTED missing command: nc",
			wantVerdict: VerdictInconclusive,
			wantReason:  "missing command: nc",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			result, err := interpretIdleTimeoutOutput(tc.output, 60, nil)
			if err != nil {
				t.Fatalf("interpretIdleTimeoutOutput returned error: %v", err)
			}
			if result.Verdict != tc.wantVerdict || !strings.Contains(result.Reason, tc.wantReason) {
				t.Fatalf("result = %#v, want verdict %q and reason containing %q", result, tc.wantVerdict, tc.wantReason)
			}
			if result.Measurement != nil {
				if result.Measurement.ConnectionEstablished != tc.wantEstablished ||
					result.Measurement.ConnectionClosed != tc.wantClosed {
					t.Errorf("measurement = %#v, want established=%v closed=%v", result.Measurement, tc.wantEstablished, tc.wantClosed)
				}
				if result.Measurement.ObservationLimitSeconds != 60 {
					t.Errorf("observation limit = %d, want 60", result.Measurement.ObservationLimitSeconds)
				}
			} else if tc.wantEstablished || tc.wantClosed {
				t.Error("measurement is nil for an established connection")
			}
		})
	}
}

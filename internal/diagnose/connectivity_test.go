package diagnose

import (
	"context"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/client-go/kubernetes/fake"
)

func connectivityDNSObjects() []runtime.Object {
	ready := true
	return []runtime.Object{
		&corev1.Service{
			ObjectMeta: metav1.ObjectMeta{Namespace: "kube-system", Name: dnsServiceName},
			Spec: corev1.ServiceSpec{
				ClusterIP: "10.96.0.10",
				Selector:  map[string]string{"app": "dns"},
				Ports: []corev1.ServicePort{
					{Name: "dns-udp", Port: 53, Protocol: corev1.ProtocolUDP},
					{Name: "dns-tcp", Port: 53, Protocol: corev1.ProtocolTCP},
				},
			},
		},
		&corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Namespace: "kube-system", Name: "coredns", Labels: map[string]string{"app": "dns"}},
			Status:     corev1.PodStatus{Conditions: []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionTrue}}},
		},
		&discoveryv1.EndpointSlice{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "kube-system",
				Name:      "kube-dns-slice",
				Labels:    map[string]string{discoveryv1.LabelServiceName: dnsServiceName},
			},
			Endpoints: []discoveryv1.Endpoint{{Conditions: discoveryv1.EndpointConditions{Ready: &ready}}},
		},
	}
}

func connectivityBaseObjects(targetPort intstr.IntOrString, backends ...*corev1.Pod) []runtime.Object {
	objects := connectivityDNSObjects()
	objects = append(objects,
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "apps"}},
		&corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "client", Labels: map[string]string{"app": "client"}},
			Status:     corev1.PodStatus{PodIP: "10.1.0.10"},
		},
		&corev1.Service{
			ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "web"},
			Spec: corev1.ServiceSpec{
				ClusterIP: "10.96.0.20",
				Selector:  map[string]string{"app": "web"},
				Ports: []corev1.ServicePort{{
					Port:       80,
					Protocol:   corev1.ProtocolTCP,
					TargetPort: targetPort,
				}},
			},
		},
	)

	ready := true
	endpoints := make([]discoveryv1.Endpoint, 0, len(backends))
	for _, backend := range backends {
		objects = append(objects, backend)
		endpoints = append(endpoints, discoveryv1.Endpoint{
			Addresses:  []string{backend.Status.PodIP},
			Conditions: discoveryv1.EndpointConditions{Ready: &ready},
			TargetRef: &corev1.ObjectReference{
				Kind:      "Pod",
				Namespace: backend.Namespace,
				Name:      backend.Name,
			},
		})
	}
	objects = append(objects, &discoveryv1.EndpointSlice{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "apps",
			Name:      "web-slice",
			Labels:    map[string]string{discoveryv1.LabelServiceName: "web"},
		},
		Endpoints: endpoints,
	})
	return objects
}

func connectivityBackend(name string, labels map[string]string) *corev1.Pod {
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: name, Labels: labels},
		Spec: corev1.PodSpec{Containers: []corev1.Container{{
			Name:  "web",
			Ports: []corev1.ContainerPort{{Name: "http", ContainerPort: 8080}},
		}}},
		Status: corev1.PodStatus{
			PodIP:      "10.2.0.20",
			Conditions: []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionTrue}},
		},
	}
}

func connectivityIngressPolicy(name string, selector, allowedSource map[string]string, port int32) *networkingv1.NetworkPolicy {
	policy := &networkingv1.NetworkPolicy{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: name},
		Spec: networkingv1.NetworkPolicySpec{
			PodSelector: metav1.LabelSelector{MatchLabels: selector},
			PolicyTypes: []networkingv1.PolicyType{networkingv1.PolicyTypeIngress},
		},
	}
	if allowedSource != nil {
		value := intstr.FromInt32(port)
		protocol := corev1.ProtocolTCP
		policy.Spec.Ingress = []networkingv1.NetworkPolicyIngressRule{{
			From:  []networkingv1.NetworkPolicyPeer{{PodSelector: &metav1.LabelSelector{MatchLabels: allowedSource}}},
			Ports: []networkingv1.NetworkPolicyPort{{Port: &value, Protocol: &protocol}},
		}}
	}
	return policy
}

func connectivityTestFlow() ConnectivityFlow {
	return ConnectivityFlow{
		SourceNamespace:      "apps",
		SourcePod:            "client",
		DestinationNamespace: "apps",
		DestinationService:   "web",
		Port:                 80,
		Protocol:             corev1.ProtocolTCP,
	}
}

func TestDiagnoseConnectivity(t *testing.T) {
	tests := []struct {
		name        string
		objects     []runtime.Object
		wantVerdict string
		wantStep    string
		wantReason  string
	}{
		{
			name: "allowed policy on resolved named targetPort",
			objects: append(
				connectivityBaseObjects(intstr.FromString("http"), connectivityBackend("web-1", map[string]string{"app": "web"})),
				connectivityIngressPolicy("allow-client", map[string]string{"app": "web"}, map[string]string{"app": "client"}, 8080),
			),
			wantVerdict: VerdictOK,
			wantReason:  "is allowed by the checked DNS, Service, and standard NetworkPolicy checks",
		},
		{
			name: "network policy blocks the backend",
			objects: append(
				connectivityBaseObjects(intstr.FromInt32(8080), connectivityBackend("web-1", map[string]string{"app": "web"})),
				connectivityIngressPolicy("deny-client", map[string]string{"app": "web"}, nil, 0),
			),
			wantVerdict: VerdictBlocked,
			wantStep:    StepNetworkPolicy,
			wantReason:  "for all 1 ready backend Pod",
		},
		{
			name: "a blocked backend is detected among multiple endpoints",
			objects: append(
				connectivityBaseObjects(
					intstr.FromInt32(8080),
					connectivityBackend("web-1", map[string]string{"app": "web"}),
					connectivityBackend("web-2", map[string]string{"app": "web", "tier": "restricted"}),
				),
				connectivityIngressPolicy("deny-restricted", map[string]string{"tier": "restricted"}, nil, 0),
			),
			wantVerdict: VerdictBlocked,
			wantStep:    StepNetworkPolicy,
			wantReason:  "for 1 of 2 ready backend Pod",
		},
		{
			name: "unresolved named targetPort on a backend is inconclusive",
			objects: func() []runtime.Object {
				missingPort := connectivityBackend("web-2", map[string]string{"app": "web"})
				missingPort.Spec.Containers[0].Ports = nil
				return connectivityBaseObjects(
					intstr.FromString("http"),
					connectivityBackend("web-1", map[string]string{"app": "web"}),
					missingPort,
				)
			}(),
			wantVerdict: VerdictInconclusive,
			wantReason:  "is inconclusive",
		},
		{
			name:        "DNS failure stops later checks",
			objects:     nil,
			wantVerdict: VerdictBlocked,
			wantStep:    StepDNS,
			wantReason:  "DNS Service kube-system/kube-dns does not exist",
		},
		{
			name: "Service failure follows a successful DNS check",
			objects: func() []runtime.Object {
				objects := connectivityBaseObjects(intstr.FromInt32(8080), connectivityBackend("web-1", map[string]string{"app": "web"}))
				for i, object := range objects {
					if svc, ok := object.(*corev1.Service); ok && svc.Namespace == "apps" {
						return append(objects[:i], objects[i+1:]...)
					}
				}
				return objects
			}(),
			wantVerdict: VerdictBlocked,
			wantStep:    StepService,
			wantReason:  "does not exist",
		},
		{
			name: "ready endpoint without Pod reference is inconclusive",
			objects: func() []runtime.Object {
				objects := connectivityBaseObjects(intstr.FromInt32(8080), connectivityBackend("web-1", map[string]string{"app": "web"}))
				for _, object := range objects {
					if slice, ok := object.(*discoveryv1.EndpointSlice); ok && slice.Namespace == "apps" {
						slice.Endpoints[0].TargetRef = nil
					}
				}
				return objects
			}(),
			wantVerdict: VerdictInconclusive,
			wantReason:  "do not identify backing Pods",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cs := fake.NewSimpleClientset(tc.objects...)
			got, err := DiagnoseConnectivity(context.Background(), cs, connectivityTestFlow())
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got.Verdict != tc.wantVerdict {
				t.Errorf("verdict = %q, want %q (reason: %s)", got.Verdict, tc.wantVerdict, got.Reason)
			}
			if got.FailedStep != tc.wantStep {
				t.Errorf("failed_step = %q, want %q", got.FailedStep, tc.wantStep)
			}
			if !strings.Contains(got.Reason, tc.wantReason) {
				t.Errorf("reason = %q, want it to contain %q", got.Reason, tc.wantReason)
			}
		})
	}
}

func TestDiagnoseConnectivityRejectsInvalidFlow(t *testing.T) {
	tests := []struct {
		name string
		flow ConnectivityFlow
		want string
	}{
		{
			name: "required fields",
			flow: ConnectivityFlow{},
			want: "source namespace and pod",
		},
		{
			name: "invalid port",
			flow: ConnectivityFlow{
				SourceNamespace: "apps", SourcePod: "client",
				DestinationNamespace: "apps", DestinationService: "web",
			},
			want: "port must be between 1 and 65535",
		},
		{
			name: "invalid protocol",
			flow: ConnectivityFlow{
				SourceNamespace: "apps", SourcePod: "client",
				DestinationNamespace: "apps", DestinationService: "web",
				Port: 80, Protocol: corev1.Protocol("ICMP"),
			},
			want: "protocol must be TCP, UDP, or SCTP",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := DiagnoseConnectivity(context.Background(), fake.NewSimpleClientset(), tc.flow)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %v, want it to contain %q", err, tc.want)
			}
		})
	}
}

// Package kube builds the Kubernetes client the server uses.
package kube

import (
	"fmt"

	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"
)

// NewClientWithConfig returns a clientset plus the rest.Config behind it
// (the exec-based probe needs the config).
//
// Empty kubeconfig/kubeContext fall back to $KUBECONFIG or ~/.kube/config and
// its current context, and then to the in-cluster service account.
func NewClientWithConfig(kubeconfig, kubeContext, userAgent string) (kubernetes.Interface, *rest.Config, error) {
	rules := clientcmd.NewDefaultClientConfigLoadingRules()
	if kubeconfig != "" {
		rules.ExplicitPath = kubeconfig
	}
	overrides := &clientcmd.ConfigOverrides{CurrentContext: kubeContext}

	cfg, err := clientcmd.NewNonInteractiveDeferredLoadingClientConfig(rules, overrides).ClientConfig()
	if err != nil {
		return nil, nil, fmt.Errorf("load kubernetes config: %w", err)
	}
	cfg.UserAgent = userAgent
	cfg.QPS = 20
	cfg.Burst = 40

	cs, err := kubernetes.NewForConfig(cfg)
	if err != nil {
		return nil, nil, fmt.Errorf("create kubernetes client: %w", err)
	}
	return cs, cfg, nil
}

package tools

import (
	"context"
	"strings"
	"testing"
)

func TestRunProbeRequiresApprovalBeforeValidation(t *testing.T) {
	handler := runProbe(nil)
	_, _, err := handler(context.Background(), nil, RunProbeInput{})
	if err == nil || !strings.Contains(err.Error(), "explicit user approval") {
		t.Fatalf("error = %v, want explicit user approval requirement", err)
	}
}

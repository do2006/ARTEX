package agent

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func TestAssessEndpointTelemetryUsesPlatformCommandsAndPreservesUnknown(t *testing.T) {
	calls := 0
	got := assessEndpointTelemetry(context.Background(), "windows", func(_ context.Context, name string, args ...string) telemetryCommandResult {
		calls++
		if name == "auditpol.exe" {
			return telemetryCommandResult{Err: errors.New("access denied")}
		}
		return telemetryCommandResult{Output: "{\"status\":\"running\"}"}
	})
	if calls != 4 {
		t.Fatalf("expected four live Windows checks, got %d", calls)
	}
	checks := got["checks"].([]telemetryCheck)
	var unknown bool
	for _, check := range checks {
		if check.Name == "windows_audit_policy" && check.Status == "unknown" && strings.Contains(check.Details, "access denied") {
			unknown = true
		}
	}
	if !unknown {
		t.Fatalf("failed query was not preserved as unknown: %+v", checks)
	}
}

func TestAssessEndpointTelemetryUnsupportedPlatformIsExplicit(t *testing.T) {
	got := assessEndpointTelemetry(context.Background(), "plan9", func(context.Context, string, ...string) telemetryCommandResult {
		t.Fatal("unsupported platform must not execute commands")
		return telemetryCommandResult{}
	})
	checks := got["checks"].([]telemetryCheck)
	if len(checks) != 1 || checks[0].Status != "unsupported" {
		t.Fatalf("unexpected unsupported result: %+v", got)
	}
}

func TestEndpointTelemetryToolIsRegisteredForExecutionAgents(t *testing.T) {
	byKey := map[string][]string{}
	for _, seed := range BuiltinToolSeeds() {
		byKey[seed.Key] = seed.Agents
	}
	agents := byKey["endpoint_telemetry_assessment"]
	for _, want := range []string{"planner", "worker", "pentest"} {
		found := false
		for _, got := range agents {
			if got == want {
				found = true
			}
		}
		if !found {
			t.Errorf("endpoint_telemetry_assessment not bound to %s: %v", want, agents)
		}
	}
}

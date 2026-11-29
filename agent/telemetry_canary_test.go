package agent

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func TestRunTelemetryCanaryEmitsAndVerifiesLinuxMarker(t *testing.T) {
	calls := 0
	result := runTelemetryCanary(context.Background(), "linux", "ARTEX-CANARY-test123", func(_ context.Context, name string, args ...string) telemetryCommandResult {
		calls++
		if calls == 1 && (name != "logger" || len(args) < 3) {
			t.Fatalf("unexpected emit command: %s %v", name, args)
		}
		if calls == 2 && name != "journalctl" {
			t.Fatalf("unexpected verification command: %s %v", name, args)
		}
		return telemetryCommandResult{Output: "ARTEX-CANARY-test123"}
	})
	if calls != 2 {
		t.Fatalf("expected emit + verify, got %d", calls)
	}
	if result["status"] != "observed" {
		t.Fatalf("marker should be observed: %#v", result)
	}
}

func TestRunTelemetryCanaryDoesNotVerifyAfterEmissionFailure(t *testing.T) {
	calls := 0
	result := runTelemetryCanary(context.Background(), "darwin", "ARTEX-CANARY-test123", func(context.Context, string, ...string) telemetryCommandResult {
		calls++
		return telemetryCommandResult{Err: errors.New("permission denied")}
	})
	if calls != 1 {
		t.Fatalf("verification should not run after failed emission; calls=%d", calls)
	}
	if result["status"] != "emit-failed" {
		t.Fatalf("expected emit-failed: %#v", result)
	}
}

func TestTelemetryCanaryIDIsUniqueAndTagged(t *testing.T) {
	a, err := newTelemetryCanaryID()
	if err != nil {
		t.Fatal(err)
	}
	b, err := newTelemetryCanaryID()
	if err != nil {
		t.Fatal(err)
	}
	if a == b || !strings.HasPrefix(a, "ARTEX-CANARY-") {
		t.Fatalf("invalid or duplicate ids: %q %q", a, b)
	}
}

func TestTelemetryCanaryUnsupportedPlatformDoesNotExecute(t *testing.T) {
	result := runTelemetryCanary(context.Background(), "plan9", "marker", func(context.Context, string, ...string) telemetryCommandResult {
		t.Fatal("unsupported platform must not execute")
		return telemetryCommandResult{}
	})
	if result["status"] != "unsupported" {
		t.Fatalf("unexpected result: %#v", result)
	}
}

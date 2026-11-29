package server

import "testing"

func TestSpecialistDispatchToolIsAvailableToOrchestrator(t *testing.T) {
	s := &Server{}
	tool := s.toolDispatchSpecialist()
	if tool.Name() != "dispatch_specialist" {
		t.Fatalf("unexpected tool name %q", tool.Name())
	}
	if _, ok := tool.InputSchema()["properties"].(map[string]any); !ok {
		t.Fatalf("dispatch tool schema has no properties: %#v", tool.InputSchema())
	}
	found := false
	for _, candidate := range s.orchestrationTools() {
		if candidate.Name() == "dispatch_specialist" {
			found = true
			break
		}
	}
	if !found {
		t.Fatal("dispatch_specialist is not in orchestration tool catalog")
	}
}

func TestSpecialistDispatchWhitelistMatchesSeededTeam(t *testing.T) {
	keys := specialistDispatchKeys()
	if len(keys) != 7 {
		t.Fatalf("expected seven shipped specialists, got %d", len(keys))
	}
	for _, key := range []string{
		"recon_lead", "web_app_assessor", "network_assessor", "identity_assessor",
		"post_compromise_assessor", "detection_assessor", "cleanup_coordinator",
	} {
		if !keys[key] {
			t.Errorf("missing specialist key %q", key)
		}
	}
	if keys["auto"] || keys["mainagent"] || keys["worker"] {
		t.Fatal("dispatch whitelist must exclude non-specialist agents")
	}
}

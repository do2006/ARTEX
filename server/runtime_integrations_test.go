package server

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

func TestRuntimeIntegrationsInventoryReadsLiveRegistry(t *testing.T) {
	s, _, _ := trafficEvidenceServer(t)
	if err := s.m.pg.SeedTool("inventory-native-fixture", "fixture native tool", json.RawMessage(`{"type":"object","properties":{}}`), json.RawMessage(`["auto"]`)); err != nil {
		t.Fatal(err)
	}
	tool := s.toolRuntimeIntegrations()
	result, err := tool.Call(context.Background(), json.RawMessage(`{}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if result.IsError {
		t.Fatalf("inventory returned error: %s", result.Flatten())
	}
	body := result.Flatten()
	for _, want := range []string{"inventory-native-fixture", "mcp_servers", "custom_tools", "discovered_skills", "registry_source"} {
		if !strings.Contains(body, want) {
			t.Errorf("inventory missing %q: %s", want, body)
		}
	}
}

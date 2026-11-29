package agent

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"testing"
)

func TestDiscoverRuntimeToolsReportsInstalledAndMissingBinaries(t *testing.T) {
	got := discoverRuntimeTools(func(name string) (string, error) {
		if name == "nmap" {
			return filepath.Join("opt", "nmap"), nil
		}
		return "", errors.New("not found")
	})
	var nmap, nuclei bool
	for _, item := range got {
		if item.Name == "nmap" {
			nmap = item.Available && item.Path == filepath.Join("opt", "nmap")
		}
		if item.Name == "nuclei" {
			nuclei = !item.Available && item.Path == ""
		}
	}
	if !nmap || !nuclei {
		t.Fatalf("inventory did not accurately report installed and missing tools: nmap=%v nuclei=%v", nmap, nuclei)
	}
}

func TestRuntimeInventoryToolExecutesAndReturnsLiveInventory(t *testing.T) {
	tool := NewToolSet(nil, "test").runtimeToolInventory()
	result, err := tool.Call(context.Background(), json.RawMessage(`{}`), nil)
	if err != nil || result.IsError {
		t.Fatalf("runtime inventory call failed: result=%v err=%v", result, err)
	}
	var payload struct {
		Total     int             `json:"total"`
		Installed int             `json:"installed"`
		Missing   int             `json:"missing"`
		Tools     []runtimeBinary `json:"tools"`
	}
	if err := json.Unmarshal([]byte(result.Flatten()), &payload); err != nil {
		t.Fatalf("decode inventory result: %v; body=%s", err, result.Flatten())
	}
	if payload.Total != len(runtimeBinaries) || payload.Total != payload.Installed+payload.Missing || len(payload.Tools) != payload.Total {
		t.Fatalf("inconsistent live inventory totals: %+v", payload)
	}
}

func TestRuntimeInventoryToolIsRegisteredForExecutionAgents(t *testing.T) {
	seeds := map[string][]string{}
	for _, seed := range BuiltinToolSeeds() {
		seeds[seed.Key] = seed.Agents
	}
	agents, ok := seeds["runtime_tool_inventory"]
	if !ok {
		t.Fatal("runtime_tool_inventory missing from built-in catalog")
	}
	for _, want := range []string{"planner", "worker", "pentest"} {
		found := false
		for _, agent := range agents {
			if agent == want {
				found = true
			}
		}
		if !found {
			t.Errorf("runtime_tool_inventory not bound to %s: %v", want, agents)
		}
	}
}

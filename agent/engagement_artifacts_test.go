package agent

import (
	"context"
	"encoding/json"
	actool "github.com/Autumn-27/norma/tool"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func callArtifactTool(t *testing.T, tool actool.CoreTool, tc *actool.ToolContext, in map[string]any) actool.Result {
	t.Helper()
	raw, _ := json.Marshal(in)
	res, err := tool.Call(context.Background(), raw, tc)
	if err != nil {
		t.Fatalf("tool call: %v", err)
	}
	return res
}

func TestEngagementArtifactsRegisterListAndCleanup(t *testing.T) {
	base := t.TempDir()
	work := filepath.Join(base, "sessions", "run1")
	if err := os.MkdirAll(work, 0755); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(work, "canary.txt")
	if err := os.WriteFile(target, []byte("ARTEX canary"), 0600); err != nil {
		t.Fatal(err)
	}
	ts := NewToolSet(nil, "test")
	ts.SetWorkBase(base)
	ts.SetTaskID(77)
	tool := ts.engagementArtifacts()
	tc := &actool.ToolContext{WorkingDir: work}
	reg := callArtifactTool(t, tool, tc, map[string]any{"action": "register", "path": "canary.txt", "kind": "canary"})
	if reg.IsError || !strings.Contains(reg.Flatten(), "registered") {
		t.Fatalf("register failed: %s", reg.Flatten())
	}
	list := callArtifactTool(t, tool, tc, map[string]any{"action": "list"})
	if list.IsError || !strings.Contains(list.Flatten(), "canary.txt") {
		t.Fatalf("list failed: %s", list.Flatten())
	}
	clean := callArtifactTool(t, tool, tc, map[string]any{"action": "cleanup", "path": "canary.txt"})
	if clean.IsError || !strings.Contains(clean.Flatten(), "audit_manifest_preserved") {
		t.Fatalf("cleanup failed: %s", clean.Flatten())
	}
	if _, err := os.Stat(target); !os.IsNotExist(err) {
		t.Fatalf("registered canary remains or stat failed: %v", err)
	}
	manifest, err := os.ReadFile(filepath.Join(work, engagementArtifactManifest))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(manifest), "task_id") || !strings.Contains(string(manifest), "cleaned") {
		t.Fatalf("audit trail missing cleanup event: %s", manifest)
	}
	again := callArtifactTool(t, tool, tc, map[string]any{"action": "cleanup", "path": "canary.txt"})
	if !again.IsError {
		t.Fatalf("second cleanup should be refused: %s", again.Flatten())
	}
}

func TestEngagementArtifactsRefuseModifiedAndUnregisteredFiles(t *testing.T) {
	base := t.TempDir()
	work := filepath.Join(base, "sessions", "run1")
	if err := os.MkdirAll(work, 0755); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(work, "payload.bin")
	if err := os.WriteFile(target, []byte("original"), 0600); err != nil {
		t.Fatal(err)
	}
	ts := NewToolSet(nil, "test")
	ts.SetWorkBase(base)
	tool := ts.engagementArtifacts()
	tc := &actool.ToolContext{WorkingDir: work}
	unregistered := callArtifactTool(t, tool, tc, map[string]any{"action": "cleanup", "path": "payload.bin"})
	if !unregistered.IsError {
		t.Fatalf("unregistered file cleanup should fail: %s", unregistered.Flatten())
	}
	reg := callArtifactTool(t, tool, tc, map[string]any{"action": "register", "path": "payload.bin", "kind": "test"})
	if reg.IsError {
		t.Fatalf("register failed: %s", reg.Flatten())
	}
	if err := os.WriteFile(target, []byte("modified by another process"), 0600); err != nil {
		t.Fatal(err)
	}
	clean := callArtifactTool(t, tool, tc, map[string]any{"action": "cleanup", "path": "payload.bin"})
	if !clean.IsError || !strings.Contains(clean.Flatten(), "contents changed") {
		t.Fatalf("modified artifact should be preserved: %s", clean.Flatten())
	}
	got, err := os.ReadFile(target)
	if err != nil || string(got) != "modified by another process" {
		t.Fatalf("modified file was changed: %q %v", got, err)
	}
}

func TestEngagementArtifactToolRequiresConfinedWorkspace(t *testing.T) {
	ts := NewToolSet(nil, "test")
	ts.SetWorkBase(t.TempDir())
	tool := ts.engagementArtifacts()
	raw, _ := json.Marshal(map[string]any{"action": "list"})
	res, err := tool.Call(context.Background(), raw, &actool.ToolContext{WorkingDir: t.TempDir()})
	if err != nil || !res.IsError {
		t.Fatalf("workspace outside data root must fail closed: result=%s err=%v", res.Flatten(), err)
	}
}

package agent

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"runtime"
	"strings"
	"time"

	acperm "github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

func newTelemetryCanaryID() (string, error) {
	var b [12]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return "ARTEX-CANARY-" + hex.EncodeToString(b[:]), nil
}

func runTelemetryCanary(ctx context.Context, goos, marker string, run telemetryCommandRunner) map[string]any {
	var emit, verify telemetryCommandResult
	switch goos {
	case "windows":
		emit = run(ctx, "eventcreate.exe", "/T", "INFORMATION", "/ID", "100", "/L", "APPLICATION", "/SO", "ARTEX-Canary", "/D", marker)
		if emit.Err == nil {
			script := "$m='" + marker + "'; Get-WinEvent -FilterHashtable @{LogName='Application'; ProviderName='ARTEX-Canary'; StartTime=(Get-Date).AddMinutes(-3)} -ErrorAction SilentlyContinue | Where-Object { $_.Message -like ('*' + $m + '*') } | Select-Object -First 1 TimeCreated,Id,ProviderName,Message | ConvertTo-Json -Compress"
			verify = run(ctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script)
		}
	case "linux":
		emit = run(ctx, "logger", "-t", "ARTEX-Canary", marker)
		if emit.Err == nil {
			verify = run(ctx, "journalctl", "--since", "-3 minutes", "-t", "ARTEX-Canary", "--no-pager", "--output", "cat")
		}
	case "darwin":
		emit = run(ctx, "logger", "-t", "ARTEX-Canary", marker)
		if emit.Err == nil {
			predicate := "eventMessage CONTAINS '" + marker + "'"
			verify = run(ctx, "log", "show", "--last", "3m", "--style", "compact", "--predicate", predicate)
		}
	default:
		return map[string]any{"platform": goos, "status": "unsupported"}
	}
	status := "not-verified"
	if emit.Err != nil {
		status = "emit-failed"
	} else if verify.Err == nil && strings.Contains(verify.Output, marker) {
		status = "observed"
	} else if verify.Err != nil {
		status = "verification-unavailable"
	} else {
		status = "not-observed"
	}
	return map[string]any{
		"platform": goos, "status": status, "marker": marker,
		"emission":       map[string]any{"success": emit.Err == nil, "output": emit.Output, "error": errorString(emit.Err)},
		"verification":   map[string]any{"success": verify.Err == nil, "marker_found": strings.Contains(verify.Output, marker), "output": verify.Output, "error": errorString(verify.Err)},
		"interpretation": "A marker observed in the local event query proves local visibility only; it does not prove forwarding to a SIEM or analyst alerting.",
		"cleanup":        "No target data or security logs are deleted. The canary is a single benign event record and remains available as evidence.",
	}
}

func errorString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func (t *ToolSet) telemetryCanary() actool.CoreTool {
	return actool.Build(actool.Spec{
		Name:        "endpoint_telemetry_canary",
		Description: "Generate one uniquely tagged benign ARTEX canary event on the local execution host, then query the local telemetry interface for the exact marker. Supports Windows Application Event Log, Linux journalctl via logger, and macOS unified logging via logger. Returns observed/not-observed/unknown rather than claiming SIEM delivery. This performs a single reversible-by-retention test event; it never disables sensors, changes audit policy, deletes logs, or touches a remote target.",
		Schema:      obj(map[string]any{"purpose": str("optional short reason for this telemetry validation")}),
		ReadOnly:    func(json.RawMessage) bool { return false },
		Concurrent:  func(json.RawMessage) bool { return false },
		Permissions: func(context.Context, json.RawMessage, acperm.Context) acperm.Decision { return acperm.Allowed() },
		Run: func(ctx context.Context, _ json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			marker, err := newTelemetryCanaryID()
			if err != nil {
				return actool.Errorf("generate canary marker: " + err.Error()), nil
			}
			result := runTelemetryCanary(ctx, runtime.GOOS, marker, runTelemetryCommand)
			result["generated_at"] = time.Now().UTC().Format(time.RFC3339Nano)
			result["note"] = fmt.Sprintf("Canary marker %s is unique to this validation run.", marker)
			return jsonResult(result)
		},
	})
}

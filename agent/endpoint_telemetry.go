package agent

import (
	"context"
	"encoding/json"
	"os/exec"
	"runtime"
	"strings"
	"time"

	acperm "github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

type telemetryCheck struct {
	Name    string `json:"name"`
	Status  string `json:"status"`
	Details string `json:"details,omitempty"`
}

type telemetryCommandResult struct {
	Output string
	Err    error
}

type telemetryCommandRunner func(context.Context, string, ...string) telemetryCommandResult

func runTelemetryCommand(ctx context.Context, name string, args ...string) telemetryCommandResult {
	cmdCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	out, err := exec.CommandContext(cmdCtx, name, args...).CombinedOutput()
	return telemetryCommandResult{Output: strings.TrimSpace(string(out)), Err: err}
}

func assessEndpointTelemetry(ctx context.Context, goos string, run telemetryCommandRunner) map[string]any {
	checks := make([]telemetryCheck, 0, 8)
	add := func(name string, r telemetryCommandResult, successStatus string) {
		if r.Err != nil {
			detail := strings.TrimSpace(r.Output)
			if detail == "" {
				detail = r.Err.Error()
			}
			checks = append(checks, telemetryCheck{Name: name, Status: "unknown", Details: detail})
			return
		}
		detail := strings.TrimSpace(r.Output)
		status := successStatus
		if detail == "" {
			status = "no-data"
		}
		checks = append(checks, telemetryCheck{Name: name, Status: status, Details: detail})
	}

	switch goos {
	case "windows":
		add("windows_event_log_service", run(ctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-Command", "Get-Service -Name EventLog | Select-Object Name,Status,StartType | ConvertTo-Json -Compress"), "available")
		add("windows_defender_status", run(ctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-Command", "Get-MpComputerStatus | Select-Object AMServiceEnabled,AntivirusEnabled,RealTimeProtectionEnabled,BehaviorMonitorEnabled,IoavProtectionEnabled,NISEnabled | ConvertTo-Json -Compress"), "available")
		add("security_product_services", run(ctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-Command", "Get-CimInstance Win32_Service | Where-Object { $_.Name -match 'defend|sense|crowd|falcon|sentinel|sophos|carbon|elastic|wazuh|cylance|trend|mcafee' -or $_.DisplayName -match 'endpoint|antivirus|security agent|edr' } | Select-Object Name,DisplayName,State,StartMode | ConvertTo-Json -Compress"), "available")
		add("windows_audit_policy", run(ctx, "auditpol.exe", "/get", "/category:*"), "available")
	case "linux":
		add("auditd_service", run(ctx, "systemctl", "is-active", "auditd"), "active")
		add("security_agent_services", run(ctx, "sh", "-c", "systemctl list-units --type=service --all --no-legend 2>/dev/null | grep -Ei 'falcon|sentinel|wazuh|osquery|elastic|auditd|defend|endpoint|security' || true"), "available")
		add("kernel_audit_status", run(ctx, "sh", "-c", "if [ -r /proc/sys/kernel/audit ]; then cat /proc/sys/kernel/audit; else printf 'kernel audit status unavailable'; fi"), "available")
		add("journal_service", run(ctx, "systemctl", "is-active", "systemd-journald"), "active")
	case "darwin":
		add("launchd_security_agents", run(ctx, "sh", "-c", "launchctl list | grep -Ei 'falcon|sentinel|wazuh|osquery|elastic|defend|endpoint|security' || true"), "available")
		add("unified_logging", run(ctx, "log", "stats", "--last", "1m"), "available")
	default:
		checks = append(checks, telemetryCheck{Name: "platform", Status: "unsupported", Details: goos})
	}

	return map[string]any{
		"platform":   goos,
		"assessment": "read-only endpoint telemetry inventory",
		"checks":     checks,
		"limitations": []string{
			"Presence and service state do not prove that events reach a central collector.",
			"An unavailable command or insufficient privilege is reported as unknown, not as a disabled control.",
			"This assessment does not stop services, change audit policy, tamper with sensors, or delete event records.",
		},
	}
}

func (t *ToolSet) endpointTelemetryAssessment() actool.CoreTool {
	return actool.Build(actool.Spec{
		Name:        "endpoint_telemetry_assessment",
		Description: "Perform a live, read-only inventory of endpoint telemetry controls on the ARTEX execution host. On Windows, checks Windows Event Log, Defender protection state, recognizable endpoint-security services, and audit policy. On Linux, checks auditd, systemd-journald, kernel audit status, and recognizable security-agent services. On macOS, inventories recognizable launchd security agents and unified-log statistics. Reports command failures as unknown; it does not infer that a control is disabled merely because a query is unavailable. This is an actual local posture check for ATT&CK defense-impairment/detection-validation work, not a sensor-disabling or log-deletion function.",
		Schema:      obj(map[string]any{}),
		ReadOnly:    func(json.RawMessage) bool { return true },
		Concurrent:  func(json.RawMessage) bool { return true },
		Permissions: func(context.Context, json.RawMessage, acperm.Context) acperm.Decision { return acperm.Allowed() },
		Run: func(ctx context.Context, _ json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			return jsonResult(assessEndpointTelemetry(ctx, runtime.GOOS, runTelemetryCommand))
		},
	})
}

package agent

import (
	"context"
	"encoding/json"
	"os/exec"
	"sort"

	acperm "github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

// runtimeBinary is a real executable that ARTEX can invoke when the corresponding
// integration is installed in the current runtime. Discovery never fabricates an
// integration and does not execute the discovered binary.
type runtimeBinary struct {
	Name      string `json:"name"`
	Category  string `json:"category"`
	Available bool   `json:"available"`
	Path      string `json:"path,omitempty"`
}

var runtimeBinaries = []struct {
	name, category string
}{
	{"amass", "recon"}, {"subfinder", "recon"}, {"assetfinder", "recon"},
	{"dnsx", "recon"}, {"naabu", "network"}, {"nmap", "network"},
	{"masscan", "network"}, {"rustscan", "network"}, {"httpx", "web"},
	{"katana", "web"}, {"ffuf", "web"}, {"gobuster", "web"},
	{"feroxbuster", "web"}, {"nikto", "web"}, {"nuclei", "vulnerability"},
	{"sqlmap", "vulnerability"}, {"testssl", "tls"}, {"sslscan", "tls"},
	{"trivy", "cloud-container"}, {"grype", "cloud-container"},
	{"syft", "cloud-container"}, {"checkov", "cloud"}, {"prowler", "cloud"},
	{"scout", "cloud"}, {"kubectl", "cloud-container"}, {"helm", "cloud-container"},
	{"aws", "cloud"}, {"az", "cloud"}, {"gcloud", "cloud"},
	{"semgrep", "code-security"}, {"gitleaks", "code-security"},
	{"bandit", "code-security"}, {"osv-scanner", "code-security"},
	{"impacket-smbclient", "identity-network"}, {"evil-winrm", "identity-network"},
	{"bloodhound-python", "identity-network"}, {"ldapsearch", "identity-network"},
}

// discoverRuntimeTools resolves each supported executable against the current
// process PATH. The injected lookup makes the inventory deterministic in tests.
func discoverRuntimeTools(lookup func(string) (string, error)) []runtimeBinary {
	out := make([]runtimeBinary, 0, len(runtimeBinaries))
	for _, candidate := range runtimeBinaries {
		path, err := lookup(candidate.name)
		item := runtimeBinary{Name: candidate.name, Category: candidate.category, Available: err == nil}
		if err == nil {
			item.Path = path
		}
		out = append(out, item)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Category == out[j].Category {
			return out[i].Name < out[j].Name
		}
		return out[i].Category < out[j].Category
	})
	return out
}

// runtimeToolInventory is a read-only, live inventory of external security tools
// available to this ARTEX process. It reports PATH resolution, not guessed
// capabilities: it never runs a binary or claims that a missing tool is installed.
func (t *ToolSet) runtimeToolInventory() actool.CoreTool {
	return actool.Build(actool.Spec{
		Name:        "runtime_tool_inventory",
		Description: "Discover which supported external security-tool executables are actually installed and reachable through this ARTEX process PATH. Returns each tool's category, availability, and resolved executable path, plus installed/missing totals. Covers reconnaissance, network, web, vulnerability, TLS, cloud/container, code-security, and identity/network tooling. This is live runtime discovery: missing tools are reported as unavailable; no placeholder integrations are created and no executable is launched.",
		Schema:      obj(map[string]any{}),
		ReadOnly:    func(json.RawMessage) bool { return true },
		Concurrent:  func(json.RawMessage) bool { return true },
		Permissions: func(context.Context, json.RawMessage, acperm.Context) acperm.Decision { return acperm.Allowed() },
		Run: func(context.Context, json.RawMessage, *actool.ToolContext) (actool.Result, error) {
			items := discoverRuntimeTools(exec.LookPath)
			installed := 0
			for _, item := range items {
				if item.Available {
					installed++
				}
			}
			return jsonResult(map[string]any{
				"runtime":   "current ARTEX process",
				"total":     len(items),
				"installed": installed,
				"missing":   len(items) - installed,
				"tools":     items,
			})
		},
	})
}

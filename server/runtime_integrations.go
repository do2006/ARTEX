package server

import (
	"context"
	"encoding/json"
	"path/filepath"
	"sort"

	actool "github.com/Autumn-27/norma/tool"
)

func (s *Server) toolRuntimeIntegrations() actool.CoreTool {
	return roTool("runtime_integrations_inventory",
		"Enumerate the actual ARTEX integration registry from the live database and configured skill directory: native built-in tools and their agent bindings, custom command/script/HTTP tools and enabled state, configured MCP servers and cached tool counts/health, and discovered skills with their MCP dependencies. This is registry inventory, not a claim that every remote integration is currently reachable. Use mcp_status for current connection health and runtime_tool_inventory for host executables.",
		objSchema(map[string]any{}),
		func(context.Context, json.RawMessage) (actool.Result, error) {
			tools, err := s.m.pg.ListTools()
			if err != nil {
				return actool.Errorf("list tool registry: " + err.Error()), nil
			}
			mcps, err := s.m.pg.ListMCP()
			if err != nil {
				return actool.Errorf("list MCP registry: " + err.Error()), nil
			}
			skills, skillErr := loadSkillsConfined(s.skillDir)

			type toolItem struct {
				Key      string   `json:"key"`
				Kind     string   `json:"kind"`
				System   bool     `json:"system"`
				Enabled  bool     `json:"enabled"`
				Deferred bool     `json:"deferred"`
				Agents   []string `json:"agents"`
			}
			type mcpItem struct {
				Name             string `json:"name"`
				Transport        string `json:"transport"`
				Enabled          bool   `json:"enabled"`
				CachedTools      int    `json:"cached_tools"`
				LastConnectOK    *bool  `json:"last_connect_ok,omitempty"`
				LastConnectError string `json:"last_connect_error,omitempty"`
			}
			type skillItem struct {
				Directory       string   `json:"directory"`
				Name            string   `json:"name"`
				MCPDependencies []string `json:"mcp_dependencies,omitempty"`
			}
			outTools := make([]toolItem, 0, len(tools))
			for _, item := range tools {
				kind := item.Kind
				if kind == "" {
					kind = "builtin"
				}
				outTools = append(outTools, toolItem{Key: item.Key, Kind: kind, System: item.System, Enabled: item.Enabled, Deferred: item.Deferred, Agents: item.Agents})
			}
			sort.Slice(outTools, func(i, j int) bool { return outTools[i].Key < outTools[j].Key })
			outMCP := make([]mcpItem, 0, len(mcps))
			for _, item := range mcps {
				errorText := ""
				if item.LastConnectErr != nil {
					errorText = *item.LastConnectErr
				}
				outMCP = append(outMCP, mcpItem{Name: item.Name, Transport: item.Transport, Enabled: item.Enabled, CachedTools: len(item.Tools), LastConnectOK: item.LastConnectOK, LastConnectError: errorText})
			}
			outSkills := []skillItem{}
			if skills != nil {
				for _, item := range skills.List() {
					outSkills = append(outSkills, skillItem{Directory: filepath.Base(item.Dir), Name: item.Name, MCPDependencies: item.MCPs})
				}
				sort.Slice(outSkills, func(i, j int) bool { return outSkills[i].Directory < outSkills[j].Directory })
			}
			nativeCount, customCount := 0, 0
			for _, item := range outTools {
				if item.System {
					nativeCount++
				} else {
					customCount++
				}
			}
			skillError := ""
			if skillErr != nil {
				skillError = skillErr.Error()
			}
			return jsonResult(map[string]any{
				"registry_source": "live ARTEX database + confined skill directory",
				"counts":          map[string]int{"native_and_system_tools": nativeCount, "custom_tools": customCount, "mcp_servers": len(outMCP), "discovered_skills": len(outSkills)},
				"tools":           outTools, "mcp_servers": outMCP, "skills": outSkills,
				"skill_discovery_error": skillError,
				"notes": []string{
					"Disabled integrations remain listed but are not callable.",
					"MCP cached tool counts are configuration metadata; connection status is reported separately.",
					"Secrets, MCP environment variables, commands, and authentication material are intentionally excluded.",
				},
			})
		})
}

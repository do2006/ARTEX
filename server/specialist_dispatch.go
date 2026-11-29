package server

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/intercept"
	actool "github.com/Autumn-27/norma/tool"
)

// specialistDispatchKeys is deliberately derived from the shipped seed list:
// the dispatch tool cannot be used to invoke arbitrary custom agents.
func specialistDispatchKeys() map[string]bool {
	out := make(map[string]bool)
	for _, seed := range agent.SpecialistAgentSeeds() {
		out[seed.Key] = true
	}
	return out
}

func (s *Server) toolDispatchSpecialist() actool.CoreTool {
	keys := specialistDispatchKeys()
	return wrTool("dispatch_specialist",
		"Dispatch a named ARTEX specialist coordinator to investigate an objective. This starts a real specialist-agent conversation asynchronously; the specialist can inspect and steer an existing task or create bounded subtasks using ARTEX orchestration tools. Supported specialists are the shipped recon, web, network, identity, post-compromise, detection, and cleanup coordinators. If task_id is supplied, it must identify an existing task; its target-gate state is inherited by the specialist run. This does not bypass task scope, approvals, or execution controls.",
		objSchema(map[string]any{
			"specialist_key": strParam("required specialist key: recon_lead, web_app_assessor, network_assessor, identity_assessor, post_compromise_assessor, detection_assessor, or cleanup_coordinator"),
			"objective":      strParam("specific assessment objective and expected evidence"),
			"task_id":        map[string]any{"type": "integer", "description": "optional existing ARTEX task ID to provide as context; specialist runs inherit its target approval gate"},
		}, "specialist_key", "objective"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				SpecialistKey string          `json:"specialist_key"`
				Objective     string          `json:"objective"`
				TaskID        json.RawMessage `json:"task_id"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			a.SpecialistKey = strings.TrimSpace(a.SpecialistKey)
			a.Objective = strings.TrimSpace(a.Objective)
			if !keys[a.SpecialistKey] {
				return actool.Errorf("unsupported specialist_key"), nil
			}
			if a.Objective == "" {
				return actool.Errorf("objective is required"), nil
			}
			if len(a.Objective) > 12000 {
				return actool.Errorf("objective exceeds 12000 characters"), nil
			}
			spec, err := s.m.PG().GetAgentByKey(a.SpecialistKey)
			if err != nil {
				return actool.Errorf("load specialist: " + err.Error()), nil
			}
			if spec == nil || !spec.Enabled {
				return actool.Errorf("specialist is missing or disabled; check specialist agent setup"), nil
			}

			taskID := int64(0)
			if len(a.TaskID) > 0 && string(a.TaskID) != "null" {
				if err := json.Unmarshal(a.TaskID, &taskID); err != nil {
					var raw string
					if json.Unmarshal(a.TaskID, &raw) != nil {
						return actool.Errorf("task_id must be an integer"), nil
					}
					taskID, err = strconv.ParseInt(strings.TrimSpace(raw), 10, 64)
					if err != nil {
						return actool.Errorf("task_id must be an integer"), nil
					}
				}
				if taskID <= 0 {
					return actool.Errorf("task_id must be positive"), nil
				}
				task, ok := s.m.Task(strconv.FormatInt(taskID, 10))
				if !ok {
					return actool.Errorf(fmt.Sprintf("task #%d not found", taskID)), nil
				}
				if scope, ok := intercept.TargetScopeFromContext(ctx); ok && scope.TaskID != "" && scope.TaskID != strconv.FormatInt(taskID, 10) {
					return actool.Errorf("task_id does not match the caller's target-gate scope"), nil
				}
				a.Objective = fmt.Sprintf("Existing ARTEX task #%d\nDescription: %s\nGoal: %s\n\nSpecialist objective: %s", taskID, task.Description, task.Goal, a.Objective)
			}
			title := "Specialist: " + spec.Name
			s.StartTriggeredRun(a.SpecialistKey, title, a.Objective, taskID, false, "", "")
			return jsonResult(map[string]any{
				"dispatched":      true,
				"specialist_key":  a.SpecialistKey,
				"specialist_name": spec.Name,
				"task_id":         taskID,
				"execution":       "asynchronous specialist conversation",
			})
		})
}

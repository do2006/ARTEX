package server

import (
	"log"

	"github.com/Autumn-27/artex/agent"
)

// seedSpecialistAgents installs the editable operator-facing specialist team.
// It is additive: existing custom agents and operator-edited prompts are never
// overwritten, and each specialist uses ARTEX's existing task orchestration.
func (s *Server) seedSpecialistAgents() {
	const flag = "specialist_agents_seed_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}

	for _, seed := range agent.SpecialistAgentSeeds() {
		if existing, err := s.m.pg.GetAgentByKey(seed.Key); err != nil {
			log.Printf("[specialists] lookup %s failed: %v", seed.Key, err)
			continue
		} else if existing != nil {
			// A key collision may be an operator-created agent. Never replace it.
			continue
		}

		a, err := s.m.pg.CreateAgent(seed.Key, seed.Name, seed.Description)
		if err != nil {
			log.Printf("[specialists] create %s failed: %v", seed.Key, err)
			continue
		}
		if err := s.m.pg.SeedPromptIfEmpty(a.ID, seed.Prompt); err != nil {
			log.Printf("[specialists] seed prompt %s failed: %v", seed.Key, err)
			continue
		}
		if err := s.m.pg.AddAgentToToolBinding(seed.Key, seed.Tools); err != nil {
			log.Printf("[specialists] bind tools for %s failed: %v", seed.Key, err)
			continue
		}
		log.Printf("[specialists] seeded %s", seed.Key)
	}
	_ = s.m.pg.SetSetting(flag, "true")
}

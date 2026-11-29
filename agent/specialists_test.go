package agent

import (
	"strings"
	"testing"
)

func TestSpecialistAgentSeedsAreDistinctAndComplete(t *testing.T) {
	seeds := SpecialistAgentSeeds()
	if len(seeds) != 7 {
		t.Fatalf("got %d specialist agents, want 7", len(seeds))
	}
	seen := make(map[string]bool, len(seeds))
	for _, seed := range seeds {
		if seed.Key == "" || seed.Name == "" || seed.Description == "" || seed.Prompt == "" {
			t.Fatalf("incomplete specialist seed: %+v", seed)
		}
		if seen[seed.Key] {
			t.Errorf("duplicate specialist key %q", seed.Key)
		}
		seen[seed.Key] = true
		for _, tool := range specialistCoordinationTools {
			found := false
			for _, bound := range seed.Tools {
				if bound == tool {
					found = true
					break
				}
			}
			if !found {
				t.Errorf("%s is missing coordination tool %s", seed.Key, tool)
			}
		}
		if !strings.Contains(seed.Prompt, "authorized scope") {
			t.Errorf("%s prompt omits scope discipline", seed.Key)
		}
	}
}

func TestDetectionAndCleanupSpecialistsPreserveEvidence(t *testing.T) {
	seeds := map[string]SpecialistAgentSeed{}
	for _, seed := range SpecialistAgentSeeds() {
		seeds[seed.Key] = seed
	}
	detection := strings.ToLower(seeds["detection_assessor"].Prompt)
	for _, marker := range []string{"mitre", "att&ck", "independent evidence", "forensic evidence"} {
		if !strings.Contains(detection, marker) {
			t.Errorf("detection assessor prompt missing %q", marker)
		}
	}
	cleanup := strings.ToLower(seeds["cleanup_coordinator"].Prompt)
	for _, marker := range []string{"created by this engagement", "restoration", "preserve security logs", "forensic evidence"} {
		if !strings.Contains(cleanup, marker) {
			t.Errorf("cleanup coordinator prompt missing %q", marker)
		}
	}
}

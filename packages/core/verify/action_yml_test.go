package verify

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestActionYMLSecurityAndSingleRun(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "action.yml"))
	if err != nil {
		t.Fatalf("read action.yml: %v", err)
	}
	var doc struct {
		Runs struct {
			Steps []struct {
				Name string `yaml:"name"`
				Run  string `yaml:"run"`
			} `yaml:"steps"`
		} `yaml:"runs"`
	}
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("parse action.yml: %v", err)
	}
	if len(doc.Runs.Steps) == 0 {
		t.Fatal("expected steps in action.yml")
	}

	verifyInvocations := 0
	for _, st := range doc.Runs.Steps {
		if st.Run == "" {
			continue
		}
		if strings.Contains(st.Run, "${{ inputs.") || strings.Contains(st.Run, "${{") {
			t.Fatalf("step %q interpolates GitHub expression directly in run script; use env: bindings instead:\n%s", st.Name, st.Run)
		}
		if strings.Contains(st.Run, "ARGS=(verify") || strings.Contains(st.Run, "sagactl verify") || strings.Contains(st.Run, "sagactl\" verify") {
			verifyInvocations++
		}
	}
	if verifyInvocations != 1 {
		t.Fatalf("expected exactly 1 sagactl verify invocation across action.yml steps, found %d", verifyInvocations)
	}
}

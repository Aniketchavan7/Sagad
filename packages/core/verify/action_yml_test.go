package verify

import (
	"context"
	"os"
	"os/exec"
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

func TestActionYMLEnvExpansionPreservesNestedDoubleQuotes(t *testing.T) {
	bashPath, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("bash not available")
	}
	if strings.Contains(strings.ToLower(bashPath), `\system32\bash.exe`) {
		t.Skip("skipping Windows WSL bash.exe shim; runs natively on Linux CI")
	}
	script := `ARGS=(verify --markdown)
if [ -n "$INPUT_PROBE_CMD" ]; then
  ARGS+=(--probe "$INPUT_PROBE_CMD")
fi
printf '%s' "${ARGS[3]}"`
	want := `psql -c "SELECT \"ok\" FROM items WHERE id = 'abc'"`
	//nolint:gosec // test executes constant bash snippet to verify env var quoting
	cmd := exec.CommandContext(context.Background(), bashPath, "-c", script)
	cmd.Env = append(os.Environ(), "INPUT_PROBE_CMD="+want)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("bash failed: %v\n%s", err, string(out))
	}
	if string(out) != want {
		t.Fatalf("nested double quotes mangled:\ngot:  %q\nwant: %q", string(out), want)
	}
}

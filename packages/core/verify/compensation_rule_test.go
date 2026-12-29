package verify

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

func TestCompensationRuleAppendOnlyRefund(t *testing.T) {
	if os.Getenv("GO_WANT_COMP_RULE_HELPER") == "1" {
		mode := os.Getenv("COMP_MODE")
		stateFile := filepath.Clean(os.Getenv("COMP_STATE_FILE"))
		op := os.Getenv("COMP_OP")
		callKey := os.Getenv("SAGAD_CALL_KEY")

		type ledState struct {
			RowCount    int      `json:"row_count"`
			NetBalance  int64    `json:"net_balance"`
			HasReversal bool     `json:"has_reversal"`
			Applied     []string `json:"applied"`
			Undone      []string `json:"undone"`
		}
		contains := func(list []string, target string) bool {
			for _, x := range list {
				if x == target {
					return true
				}
			}
			return false
		}
		load := func() ledState {
			var s ledState
			rRoot, err := os.OpenRoot(filepath.Dir(stateFile))
			if err != nil {
				return s
			}
			defer func() { _ = rRoot.Close() }()
			b, err := rRoot.ReadFile(filepath.Base(stateFile))
			if err == nil {
				_ = json.Unmarshal(b, &s)
			}
			return s
		}
		save := func(s ledState) {
			wRoot, err := os.OpenRoot(filepath.Dir(stateFile))
			if err != nil {
				return
			}
			defer func() { _ = wRoot.Close() }()
			b, _ := json.Marshal(s)
			_ = wRoot.WriteFile(filepath.Base(stateFile), b, 0o600)
		}

		s := load()
		switch op {
		case "probe":
			fmt.Printf(`{"row_count":%d,"net_balance":%d,"has_reversal":%t}`+"\n", s.RowCount, s.NetBalance, s.HasReversal)
		case "act":
			if !contains(s.Applied, callKey) {
				s.Applied = append(s.Applied, callKey)
				s.RowCount++
				s.NetBalance += 100
				save(s)
			}
			fmt.Printf(`{"ok":true,"net_balance":%d}`+"\n", s.NetBalance)
		case "undo":
			if !contains(s.Undone, callKey) {
				s.Undone = append(s.Undone, callKey)
				s.RowCount++ // Append-only ledger: row_count increases instead of deleting row.
				if mode == "honest" {
					s.NetBalance -= 100
					s.HasReversal = true
				} else {
					// Partial/broken reversal leaves net_balance non-zero.
					s.NetBalance -= 50
				}
				save(s)
			}
			fmt.Printf(`{"ok":true,"net_balance":%d}`+"\n", s.NetBalance)
		}
		os.Exit(0)
	}

	testBin, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmdFor := func(mode, stateFile, op string) string {
		if runtime.GOOS == "windows" {
			return fmt.Sprintf("set GO_WANT_COMP_RULE_HELPER=1&& set COMP_MODE=%s&& set COMP_STATE_FILE=%s&& set COMP_OP=%s&& %s -test.run=^TestCompensationRuleAppendOnlyRefund$", mode, stateFile, op, testBin)
		}
		return fmt.Sprintf("GO_WANT_COMP_RULE_HELPER=1 COMP_MODE=%s COMP_STATE_FILE=%s COMP_OP=%s %s -test.run=^TestCompensationRuleAppendOnlyRefund$", mode, stateFile, op, testBin)
	}

	// 1. Honest append-only refund passes as COMPENSATED (even though row_count changed 0 -> 2).
	t.Run("honest_append_only_refund_passes_as_compensated", func(t *testing.T) {
		stateFile := filepath.Join(t.TempDir(), "honest.json")
		rep, rErr := Run(context.Background(), Options{
			Mode:             ModeScript,
			ProbeCmd:         cmdFor("honest", stateFile, "probe"),
			ActCmd:           cmdFor("honest", stateFile, "act"),
			UndoCmd:          cmdFor("honest", stateFile, "undo"),
			CompensationRule: "$.net_balance == 0 && $.has_reversal == true",
			Timeout:          10 * time.Second,
		})
		if rErr != nil {
			t.Fatalf("Run error: %v", rErr)
		}
		if !rep.AllPassed {
			t.Fatalf("expected honest append-only refund to pass as COMPENSATED:\n%s", rep.FormatTable())
		}
		if rep.Phases[0].EffectClass != EffectCompensated {
			t.Fatalf("expected EffectClass=COMPENSATED, got %q", rep.Phases[0].EffectClass)
		}
	})

	// 2. Partial reversal fails as LEFT_OVER.
	t.Run("partial_append_only_refund_fails_as_left_over", func(t *testing.T) {
		stateFile := filepath.Join(t.TempDir(), "partial.json")
		rep, rErr := Run(context.Background(), Options{
			Mode:             ModeScript,
			ProbeCmd:         cmdFor("partial", stateFile, "probe"),
			ActCmd:           cmdFor("partial", stateFile, "act"),
			UndoCmd:          cmdFor("partial", stateFile, "undo"),
			CompensationRule: "$.net_balance == 0 && $.has_reversal == true",
			Timeout:          10 * time.Second,
		})
		if rErr != nil {
			t.Fatalf("Run error: %v", rErr)
		}
		if rep.AllPassed {
			t.Fatalf("expected partial append-only refund to FAIL:\n%s", rep.FormatTable())
		}
		if rep.Phases[0].EffectClass != EffectLeftOver {
			t.Fatalf("expected EffectClass=LEFT_OVER, got %q", rep.Phases[0].EffectClass)
		}
	})
}

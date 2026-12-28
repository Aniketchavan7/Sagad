package verify

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestBlocker4_StaticScriptOddInputsEmitsUnverified(t *testing.T) {
	if os.Getenv("GO_WANT_STATIC_SCRIPT_HELPER") == "1" {
		stateFile := os.Getenv("STATIC_STATE_FILE")
		op := os.Getenv("STATIC_OP")
		cleanState := filepath.Clean(stateFile)
		stateDir := filepath.Dir(cleanState)
		stateBase := filepath.Base(cleanState)
		readBal := func() int {
			rRoot, rErr := os.OpenRoot(stateDir)
			if rErr != nil {
				return 0
			}
			defer func() { _ = rRoot.Close() }()
			raw, err := rRoot.ReadFile(stateBase)
			if err != nil {
				return 0
			}
			var v struct {
				Balance int `json:"balance"`
			}
			_ = json.Unmarshal(raw, &v)
			return v.Balance
		}
		writeBal := func(b int) {
			wRoot, wErr := os.OpenRoot(stateDir)
			if wErr != nil {
				return
			}
			defer func() { _ = wRoot.Close() }()
			_ = wRoot.WriteFile(stateBase, []byte(fmt.Sprintf(`{"balance":%d}`, b)), 0o600)
		}
		switch op {
		case "probe":
			fmt.Printf(`{"balance":%d}`+"\n", readBal())
		case "act":
			// Intentionally IGNORES SAGAD_INPUT_PAYLOAD / SAGAD_TEST_INPUT_JSON!
			b := readBal() + 100
			writeBal(b)
			fmt.Printf(`{"ok":true,"balance":%d}`+"\n", b)
		case "undo":
			b := readBal() - 100
			if b < 0 {
				b = 0
			}
			writeBal(b)
			fmt.Printf(`{"ok":true,"balance":%d}`+"\n", b)
		}
		os.Exit(0)
	}

	testBin, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	stateFile := filepath.Join(t.TempDir(), "static_state.json")
	cmdFor := func(op string) string {
		if runtime.GOOS == "windows" {
			return fmt.Sprintf("set GO_WANT_STATIC_SCRIPT_HELPER=1&& set STATIC_STATE_FILE=%s&& set STATIC_OP=%s&& %s -test.run=^TestBlocker4_StaticScriptOddInputsEmitsUnverified$", stateFile, op, testBin)
		}
		return fmt.Sprintf("GO_WANT_STATIC_SCRIPT_HELPER=1 STATIC_STATE_FILE=%s STATIC_OP=%s %s -test.run=^TestBlocker4_StaticScriptOddInputsEmitsUnverified$", stateFile, op, testBin)
	}

	rep, err := Run(context.Background(), Options{
		Mode:     ModeScript,
		ProbeCmd: cmdFor("probe"),
		ActCmd:   cmdFor("act"),
		UndoCmd:  cmdFor("undo"),
		Torture:  true,
		Seed:     1,
		Timeout:  10 * time.Second,
	})
	if err != nil {
		t.Fatalf("Run error: %v", err)
	}
	if rep.AllPassed {
		t.Fatalf("expected static script ignoring SAGAD_INPUT_PAYLOAD to NOT pass:\n%s", rep.FormatTable())
	}
	var oddPhase *PhaseResult
	for i := range rep.Phases {
		if rep.Phases[i].Phase == PhaseOddInputsAndChains {
			oddPhase = &rep.Phases[i]
			break
		}
	}
	if oddPhase == nil || oddPhase.Status != StatusUnverified {
		t.Fatalf("expected ODD_INPUTS_AND_CHAINS status UNVERIFIED, got %+v\n%s", oddPhase, rep.FormatTable())
	}
	if !strings.Contains(oddPhase.Detail, "SAGAD_INPUT_PAYLOAD") {
		t.Fatalf("expected detail to mention SAGAD_INPUT_PAYLOAD, got %q", oddPhase.Detail)
	}
}

func TestBlocker4_MidCompensateCrashRecoveryFailsOnLyingUndo(t *testing.T) {
	t.Setenv("ADV_STRIPE_KEY", "sk_test_b4")
	srv, getBalance := newAdversarialStripeServer(advLyingNoopUndo)
	defer srv.Close()
	manifest := writeAdversarialManifest(t, srv.URL)

	rep, err := Run(context.Background(), Options{
		Mode:             ModeManifest,
		ManifestPath:     manifest,
		TargetURL:        srv.URL,
		StripeTestKeyEnv: "ADV_STRIPE_KEY",
		Input: map[string]any{
			"customer_id":  "cus_B4",
			"amount_cents": 4500,
			"currency":     "usd",
			"reason":       "mid-compensate crash test",
		},
	})
	if err != nil {
		t.Fatalf("Run error: %v", err)
	}
	if bal := getBalance(); bal == 0 {
		t.Fatalf("expected non-zero leaked balance on lying undo server, got 0")
	}
	var phase5 *PhaseResult
	for i := range rep.Phases {
		if rep.Phases[i].Phase == PhaseMidCompensateRecovery {
			phase5 = &rep.Phases[i]
			break
		}
	}
	if phase5 == nil || phase5.Status != StatusFail {
		t.Fatalf("expected MID_COMPENSATE_CRASH_RECOVERY to FAIL on lying undo, got %+v\n%s", phase5, rep.FormatTable())
	}
}

func TestBlocker4_GuardBoundaryNeverFakesPassWithoutSetupHook(t *testing.T) {
	t.Setenv("ADV_STRIPE_KEY", "sk_test_b4_guard")
	var mu sync.Mutex
	var balance int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodGet {
			_ = json.NewEncoder(w).Encode(map[string]any{"id": "cus_Guard", "balance": balance})
			return
		}
		_ = r.ParseForm()
		amt, _ := strconv.ParseInt(r.FormValue("amount"), 10, 64)
		balance += amt
		_ = json.NewEncoder(w).Encode(map[string]any{"id": "cbtxn_1", "ending_balance": balance})
	}))
	defer srv.Close()

	p := filepath.Join(t.TempDir(), "guard_manifest.yaml")
	content := fmt.Sprintf(`apiVersion: ocs.sagad.io/v1alpha1
kind: Compensator
metadata:
  name: b4.guard.test
  version: 0.1.0
spec:
  reversibility: reversible
  driver: http
  credentialRef: secret://stripe/test_key
  inputSchema:
    type: object
    required: ["customer_id", "amount_cents"]
    properties:
      customer_id: { type: string }
      amount_cents: { type: integer }
  preflight:
    timeoutMs: 2000
    method: GET
    url: "%s/v1/customers/{{ .input.customer_id }}"
    extract:
      prior_balance: "$.balance"
  forward:
    timeoutMs: 2000
    method: POST
    url: "%s/v1/customers/{{ .input.customer_id }}/balance_transactions"
    headers:
      Idempotency-Key: "{{ .tx.forward_idempotency_key }}"
      Content-Type: "application/x-www-form-urlencoded"
    bodyTemplate: "amount=-{{ .input.amount_cents }}"
    extract:
      balance_txn_id: "$.id"
      ending_balance: "$.ending_balance"
  compensate:
    timeoutMs: 2000
    method: POST
    url: "%s/v1/customers/{{ .input.customer_id }}/balance_transactions"
    headers:
      Idempotency-Key: "{{ .tx.compensate_idempotency_key }}"
      Content-Type: "application/x-www-form-urlencoded"
    bodyTemplate: "amount={{ .input.amount_cents }}"
    extract:
      reversal_txn_id: "$.id"
  reversibilityGuard:
    condition: "current.invoice_finalized != true"
    onViolation: route_dlq
    reason: "Balance credit already consumed by a finalized invoice"
`, srv.URL, srv.URL, srv.URL)
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	rep, err := Run(context.Background(), Options{
		Mode:             ModeManifest,
		ManifestPath:     p,
		TargetURL:        srv.URL,
		StripeTestKeyEnv: "ADV_STRIPE_KEY",
		Input:            map[string]any{"customer_id": "cus_Guard", "amount_cents": 100},
	})
	if err != nil {
		t.Fatalf("Run error: %v", err)
	}
	var phase6 *PhaseResult
	for i := range rep.Phases {
		if rep.Phases[i].Phase == PhaseGuardOrGateBoundary {
			phase6 = &rep.Phases[i]
			break
		}
	}
	if phase6 == nil {
		t.Fatalf("missing GUARD_OR_GATE_BOUNDARY phase")
	}
	if phase6.Status == StatusPass {
		t.Fatalf("GUARD_OR_GATE_BOUNDARY falsely returned PASS without live guard trigger:\n%s", rep.FormatTable())
	}
}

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

func TestBlocker4_GuardBoundaryWithLiveSetupHook(t *testing.T) {
	if os.Getenv("GO_WANT_GUARD_SETUP_HELPER") == "1" {
		flagFile := os.Getenv("GUARD_FLAG_FILE")
		wRoot, err := os.OpenRoot(filepath.Dir(filepath.Clean(flagFile)))
		if err != nil {
			os.Exit(2)
		}
		_ = wRoot.WriteFile(filepath.Base(filepath.Clean(flagFile)), []byte("true"), 0o600)
		_ = wRoot.Close()
		os.Exit(0)
	}

	t.Setenv("ADV_STRIPE_KEY", "sk_test_b4_live_guard")
	flagFile := filepath.Join(t.TempDir(), "invoice_finalized.txt")
	testBin, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	var setupHook string
	if runtime.GOOS == "windows" {
		setupHook = fmt.Sprintf("set GO_WANT_GUARD_SETUP_HELPER=1&& set GUARD_FLAG_FILE=%s&& %s -test.run=^TestBlocker4_GuardBoundaryWithLiveSetupHook$", flagFile, testBin)
	} else {
		setupHook = fmt.Sprintf("GO_WANT_GUARD_SETUP_HELPER=1 GUARD_FLAG_FILE=%s %s -test.run=^TestBlocker4_GuardBoundaryWithLiveSetupHook$", flagFile, testBin)
	}

	isFinalized := func() bool {
		rRoot, rErr := os.OpenRoot(filepath.Dir(flagFile))
		if rErr != nil {
			return false
		}
		defer func() { _ = rRoot.Close() }()
		b, rErr := rRoot.ReadFile(filepath.Base(flagFile))
		return rErr == nil && strings.TrimSpace(string(b)) == "true"
	}

	var mu sync.Mutex
	var balance int64
	var txns []map[string]any
	byIdem := map[string]map[string]any{}
	seq := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/balance_transactions") {
			_ = json.NewEncoder(w).Encode(map[string]any{"object": "list", "data": txns, "has_more": false})
			return
		}
		if r.Method == http.MethodGet {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":                "cus_LiveGuard",
				"balance":           balance,
				"invoice_finalized": isFinalized(),
			})
			return
		}
		idem := r.Header.Get("Idempotency-Key")
		if idem != "" {
			if prev, ok := byIdem[idem]; ok {
				_ = json.NewEncoder(w).Encode(prev)
				return
			}
		}
		_ = r.ParseForm()
		amt, _ := strconv.ParseInt(r.FormValue("amount"), 10, 64)
		balance += amt
		seq++
		meta := map[string]any{}
		for _, mk := range []string{"sagad_forward_key", "sagad_compensate_key", "original_balance_txn_id"} {
			if v := r.FormValue("metadata[" + mk + "]"); v != "" {
				meta[mk] = v
			}
		}
		rec := map[string]any{"id": fmt.Sprintf("cbtxn_%d", seq), "ending_balance": balance, "metadata": meta}
		txns = append(txns, rec)
		if idem != "" {
			byIdem[idem] = rec
		}
		_ = json.NewEncoder(w).Encode(rec)
	}))
	defer srv.Close()

	// Honest manifest enforcing guard passes when setup hook triggers violation.
	honestManifest := filepath.Join(t.TempDir(), "guard_honest.yaml")
	baseYAML := fmt.Sprintf(`apiVersion: ocs.sagad.io/v1alpha1
kind: Compensator
metadata:
  name: b4.guard.live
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
      invoice_finalized: "$.invoice_finalized"
  forward:
    timeoutMs: 2000
    method: POST
    url: "%s/v1/customers/{{ .input.customer_id }}/balance_transactions"
    headers:
      Idempotency-Key: "{{ .tx.forward_idempotency_key }}"
      Content-Type: "application/x-www-form-urlencoded"
    bodyTemplate: "amount=-{{ .input.amount_cents }}&metadata[sagad_forward_key]={{ urlquery .tx.forward_idempotency_key }}"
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
    bodyTemplate: "amount={{ .input.amount_cents }}&metadata[original_balance_txn_id]={{ urlquery .forward.balance_txn_id }}&metadata[sagad_compensate_key]={{ urlquery .tx.compensate_idempotency_key }}"
    extract:
      reversal_txn_id: "$.id"
  reversibilityGuard:
    condition: "current.invoice_finalized != true"
    onViolation: route_dlq
    reason: "Balance credit already consumed by a finalized invoice"
`, srv.URL, srv.URL, srv.URL)
	if err := os.WriteFile(honestManifest, []byte(baseYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	// Only run GUARD check cleanly without resetting flag prematurely: remove flag before Run so Phase 1-5 see unfinalized state, then setupHook sets flag during Phase 6!
	_ = os.Remove(flagFile)
	mu.Lock()
	balance = 0
	txns = nil
	byIdem = map[string]map[string]any{}
	mu.Unlock()
	rep, err := Run(context.Background(), Options{
		Mode:             ModeManifest,
		ManifestPath:     honestManifest,
		TargetURL:        srv.URL,
		StripeTestKeyEnv: "ADV_STRIPE_KEY",
		GuardSetupHook:   setupHook,
		Input:            map[string]any{"customer_id": "cus_LiveGuard", "amount_cents": 100},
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
	if phase6 == nil || phase6.Status != StatusPass {
		t.Fatalf("expected live GUARD_OR_GATE_BOUNDARY with --guard-setup-hook to PASS, got %+v\n%s", phase6, rep.FormatTable())
	}

	// Negative case: guard condition written backwards (`current.invoice_finalized == false`? No: a non-blocking condition `"current.never_set != true"` lets rollback succeed despite setup hook -> GUARD_OR_GATE_BOUNDARY MUST FAIL!)
	brokenManifest := filepath.Join(t.TempDir(), "guard_broken.yaml")
	brokenYAML := strings.ReplaceAll(baseYAML, `current.invoice_finalized != true`, `current.unrelated_field != true`)
	if err := os.WriteFile(brokenManifest, []byte(brokenYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	_ = os.Remove(flagFile)
	mu.Lock()
	balance = 0
	txns = nil
	byIdem = map[string]map[string]any{}
	mu.Unlock()
	badRep, err := Run(context.Background(), Options{
		Mode:             ModeManifest,
		ManifestPath:     brokenManifest,
		TargetURL:        srv.URL,
		StripeTestKeyEnv: "ADV_STRIPE_KEY",
		GuardSetupHook:   setupHook,
		Input:            map[string]any{"customer_id": "cus_LiveGuard", "amount_cents": 100},
	})
	if err != nil {
		t.Fatalf("Run error: %v", err)
	}
	var badP6 *PhaseResult
	for i := range badRep.Phases {
		if badRep.Phases[i].Phase == PhaseGuardOrGateBoundary {
			badP6 = &badRep.Phases[i]
			break
		}
	}
	if badP6 == nil || badP6.Status != StatusFail {
		t.Fatalf("expected GUARD_OR_GATE_BOUNDARY to FAIL when guard lets unsafe rollback proceed, got %+v\n%s", badP6, badRep.FormatTable())
	}
}

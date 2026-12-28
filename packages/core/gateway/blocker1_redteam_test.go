package gateway_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/ArulSrivastva/Sagad/packages/core/audit"
	"github.com/ArulSrivastva/Sagad/packages/core/gate"
	"github.com/ArulSrivastva/Sagad/packages/core/gateway"
	"github.com/ArulSrivastva/Sagad/packages/core/ledger"
	"github.com/ArulSrivastva/Sagad/packages/core/ocs"
	"github.com/ArulSrivastva/Sagad/packages/core/policy"
	"github.com/ArulSrivastva/Sagad/packages/core/runner"
	"github.com/ArulSrivastva/Sagad/packages/core/saga"
)

func TestBlocker1_HTTP524AndOversized200MarkUnknownAndFailSafeRollback(t *testing.T) {
	t.Setenv("SAGAD_SECRET_STRIPE_API_KEY_RESTRICTED_BALANCE", "sk_test_blocker1")

	cases := []struct {
		name       string
		statusCode int
		respBody   string
	}{
		{
			name:       "http_524_after_credit_applied",
			statusCode: 524,
			respBody:   `{"error":"origin timed out after commit"}`,
		},
		{
			name:       "http_200_oversized_body_after_credit_applied",
			statusCode: http.StatusOK,
			respBody:   `{"id":"cbtxn_big","ending_balance":-4500,"pad":"` + strings.Repeat("a", 5<<20) + `"}`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var mu sync.Mutex
			var balance int64
			var undoHits int

			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				defer mu.Unlock()
				w.Header().Set("Content-Type", "application/json")
				if r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/v1/customers/") {
					_ = json.NewEncoder(w).Encode(map[string]any{"id": "cus_B1", "balance": balance})
					return
				}
				if r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/balance_transactions") {
					_ = r.ParseForm()
					amt, _ := strconv.ParseInt(r.FormValue("amount"), 10, 64)
					if amt > 0 {
						undoHits++
					}
					// Upstream genuinely commits the credit BEFORE returning 524 or oversized 200.
					balance += amt
					w.WriteHeader(tc.statusCode)
					_, _ = w.Write([]byte(tc.respBody))
					return
				}
				w.WriteHeader(http.StatusNotFound)
			}))
			defer srv.Close()

			manifest := &ocs.Manifest{
				APIVersion: ocs.APIVersion,
				Kind:       ocs.Kind,
				Metadata:   ocs.Metadata{Name: "stripe.customer_balance.credit", Version: "0.1.0"},
				Spec: ocs.Spec{
					Reversibility: ocs.ReversibilityReversible,
					Driver:        ocs.DriverHTTP,
					CredentialRef: "secret://stripe/api_key_restricted_balance",
					InputSchema: map[string]any{
						"type":     "object",
						"required": []string{"customer_id", "amount_cents"},
					},
					Preflight: &ocs.Operation{
						TimeoutMs: 2000,
						Method:    http.MethodGet,
						URL:       srv.URL + "/v1/customers/{{ .input.customer_id }}",
						Extract:   map[string]string{"prior_balance": "$.balance"},
					},
					Forward: &ocs.Operation{
						TimeoutMs:    2000,
						Method:       http.MethodPost,
						URL:          srv.URL + "/v1/customers/{{ .input.customer_id }}/balance_transactions",
						Headers:      map[string]string{"Content-Type": "application/x-www-form-urlencoded"},
						BodyTemplate: "amount=-{{ .input.amount_cents }}&metadata[sagad_forward_key]={{ urlquery .tx.forward_idempotency_key }}",
						Extract:      map[string]string{"balance_txn_id": "$.id", "ending_balance": "$.ending_balance"},
					},
					Compensate: &ocs.Operation{
						TimeoutMs:    2000,
						Method:       http.MethodPost,
						URL:          srv.URL + "/v1/customers/{{ .input.customer_id }}/balance_transactions",
						Headers:      map[string]string{"Content-Type": "application/x-www-form-urlencoded"},
						BodyTemplate: "amount={{ .input.amount_cents }}&metadata[original_balance_txn_id]={{ urlquery .forward.balance_txn_id }}",
						Extract:      map[string]string{"reversal_txn_id": "$.id"},
					},
				},
			}

			manifests := map[string]*ocs.Manifest{manifest.Metadata.Name: manifest}
			polCfg := &policy.Config{
				APIVersion:    "policy.sagad.io/v1alpha1",
				Version:       "1",
				DefaultAction: "deny",
				Rules:         []policy.Rule{{ID: "allow-stripe", Tool: manifest.Metadata.Name, Action: policy.ActionAllow}},
			}
			exec, _, mcpHandler, store := newTestSQLiteGateway(t, manifests, polCfg, gateway.AuthConfig{})

			runID := "run_b1_" + tc.name
			rpcBody, _ := json.Marshal(map[string]any{
				"jsonrpc": "2.0",
				"id":      1,
				"method":  "tools/call",
				"params": map[string]any{
					"name":      manifest.Metadata.Name,
					"arguments": map[string]any{"customer_id": "cus_B1", "amount_cents": 4500},
				},
			})
			req := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewReader(rpcBody))
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set(gateway.HeaderProtocolVersion, gateway.MCPProtocolVersion)
			req.Header.Set(gateway.HeaderMCPMethod, "tools/call")
			req.Header.Set(gateway.HeaderMCPName, manifest.Metadata.Name)
			req.Header.Set(gateway.HeaderRunID, runID)
			rec := httptest.NewRecorder()
			mcpHandler.ServeHTTP(rec, req)

			var rpcResp struct {
				Error *struct {
					Code    int    `json:"code"`
					Message string `json:"message"`
				} `json:"error"`
			}
			_ = json.NewDecoder(rec.Body).Decode(&rpcResp)
			if rpcResp.Error == nil || rpcResp.Error.Code != gateway.CodeOutcomeUnknown {
				t.Fatalf("expected JSON-RPC -32008 OUTCOME_UNKNOWN, got status=%d err=%+v", rec.Code, rpcResp.Error)
			}

			var step *ledger.Step
			if err := store.WithTx(context.Background(), func(tx ledger.Tx) error {
				var err error
				step, err = tx.GetStep(context.Background(), runID, 1)
				return err
			}); err != nil {
				t.Fatalf("GetStep: %v", err)
			}
			if saga.StepState(step.State) != saga.StateUnknown {
				t.Fatalf("expected ledger step state %s (NOT %s), got %s (output=%s)",
					saga.StateUnknown, saga.StateFailed, step.State, string(step.OutputJSON))
			}

			rb, err := exec.RollbackRun(context.Background(), runID, "ops-blocker1", "rollback uncertain write")
			if err != nil {
				t.Fatalf("RollbackRun: %v", err)
			}
			mu.Lock()
			finalBalance := balance
			mu.Unlock()
			if finalBalance != 0 && rb.Status == string(saga.RunCompensated) && rb.DlqCount == 0 {
				t.Fatalf("FALSE COMPENSATED: balance=%d remains applied yet RollbackRun returned status=%s dlq=%d",
					finalBalance, rb.Status, rb.DlqCount)
			}
			if rb.Status != string(saga.RunPartiallyCompensated) || rb.DlqCount < 1 {
				t.Fatalf("expected PARTIALLY_COMPENSATED with dlq>=1 for unresolved UNKNOWN write, got status=%s dlq=%d",
					rb.Status, rb.DlqCount)
			}
			if rb.Leftovers == nil || rb.Leftovers.IsEmpty() {
				t.Fatalf("expected LeftoversReport explaining uncertain committed write")
			}
		})
	}
}

func TestBlocker1_MCPSSEStreamableResponseCommitsAndRollbacks(t *testing.T) {
	var mu sync.Mutex
	var balance int64
	var sawInit, sawInitialized bool

	mcpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		accept := r.Header.Get("Accept")
		if !strings.Contains(accept, "application/json") || !strings.Contains(accept, "text/event-stream") {
			http.Error(w, fmt.Sprintf("406 Not Acceptable: missing required Accept header, got %q", accept), http.StatusNotAcceptable)
			return
		}
		var req struct {
			ID     any            `json:"id"`
			Method string         `json:"method"`
			Params map[string]any `json:"params"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		switch req.Method {
		case "initialize":
			mu.Lock()
			sawInit = true
			mu.Unlock()
			w.Header().Set("Mcp-Session-Id", "sess_sse_1")
			w.Header().Set("Content-Type", "text/event-stream")
			payload, _ := json.Marshal(map[string]any{
				"jsonrpc": "2.0",
				"id":      req.ID,
				"result": map[string]any{
					"protocolVersion": "2025-11-25",
					"capabilities":    map[string]any{"tools": map[string]any{}},
					"serverInfo":      map[string]any{"name": "sse-mock", "version": "1.0"},
				},
			})
			_, _ = fmt.Fprintf(w, "event: message\ndata: %s\n\n", payload)
			return
		case "notifications/initialized":
			if r.Header.Get("Mcp-Session-Id") != "sess_sse_1" {
				http.Error(w, "missing session id", http.StatusBadRequest)
				return
			}
			mu.Lock()
			sawInitialized = true
			mu.Unlock()
			w.WriteHeader(http.StatusAccepted)
			return
		case "tools/call":
			mu.Lock()
			okHandshake := sawInit && sawInitialized && r.Header.Get("Mcp-Session-Id") == "sess_sse_1"
			mu.Unlock()
			if !okHandshake {
				http.Error(w, "handshake not completed", http.StatusBadRequest)
				return
			}
			name, _ := req.Params["name"].(string)
			args, _ := req.Params["arguments"].(map[string]any)
			amtFloat, _ := args["amount_cents"].(float64)
			amt := int64(amtFloat)

			mu.Lock()
			switch name {
			case "credit_apply":
				balance -= amt
			case "credit_undo":
				balance += amt
			}
			curBal := balance
			mu.Unlock()

			resultPayload, _ := json.Marshal(map[string]any{
				"jsonrpc": "2.0",
				"id":      req.ID,
				"result": map[string]any{
					"content":           []map[string]any{{"type": "text", "text": fmt.Sprintf(`{"balance":%d}`, curBal)}},
					"structuredContent": map[string]any{"balance": curBal},
					"isError":           false,
				},
			})
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = fmt.Fprintf(w, ": comment keepalive\n\nevent: message\ndata: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\",\"params\":{\"progress\":50}}\n\nevent: message\ndata: %s\n\n", resultPayload)
			return
		default:
			http.Error(w, "unknown method", http.StatusBadRequest)
		}
	}))
	defer mcpSrv.Close()

	manifest := &ocs.Manifest{
		APIVersion: ocs.APIVersion,
		Kind:       ocs.Kind,
		Metadata:   ocs.Metadata{Name: "mcp.credit_apply", Version: "0.1.0"},
		Spec: ocs.Spec{
			Reversibility: ocs.ReversibilityReversible,
			Driver:        ocs.DriverMCP,
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"amount_cents"},
			},
			Forward: &ocs.Operation{
				TimeoutMs:         3000,
				ServerURL:         mcpSrv.URL,
				ToolName:          "credit_apply",
				ArgumentsTemplate: `{"amount_cents": {{ .input.amount_cents }}}`,
				Extract:           map[string]string{"balance": "$.balance"},
			},
			Compensate: &ocs.Operation{
				TimeoutMs:         3000,
				ServerURL:         mcpSrv.URL,
				ToolName:          "credit_undo",
				ArgumentsTemplate: `{"amount_cents": {{ .input.amount_cents }}}`,
				Extract:           map[string]string{"balance": "$.balance"},
			},
		},
	}

	manifests := map[string]*ocs.Manifest{manifest.Metadata.Name: manifest}
	polCfg := &policy.Config{
		APIVersion:    "policy.sagad.io/v1alpha1",
		Version:       "1",
		DefaultAction: "deny",
		Rules:         []policy.Rule{{ID: "allow-mcp", Tool: manifest.Metadata.Name, Action: policy.ActionAllow}},
	}
	dbPath := t.TempDir() + "/sse.db"
	store, err := ledger.NewSQLiteStore(context.Background(), dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.MigrateUp(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()

	rec, err := audit.NewChainRecorder([]byte(strings.Repeat("a", 32)))
	if err != nil {
		t.Fatal(err)
	}
	coord := saga.NewCoordinator(store, rec)
	pe, err := policy.NewEngine(polCfg, manifests)
	if err != nil {
		t.Fatal(err)
	}
	r := runner.NewRunner(runner.EnvSecretProvider{})
	r.RegisterDriver(ocs.DriverMCP, runner.NewMCPDriver(runner.HTTPDriverConfig{AllowPrivateNetwork: true}))
	gateSvc := gate.NewService(gate.Config{}, store, coord)
	exec := gateway.NewExecutor(store, coord, pe, r, gateSvc, manifests)

	res, err := exec.ExecuteToolCall(context.Background(), gateway.CallRequest{
		RunID:    "run_sse_1",
		AgentID:  "agent-a",
		ToolName: manifest.Metadata.Name,
		Input:    map[string]any{"amount_cents": 4500},
	})
	if err != nil {
		t.Fatalf("ExecuteToolCall SSE failed: %v", err)
	}
	if res.State != saga.StateCommitted {
		t.Fatalf("expected COMMITTED, got %s", res.State)
	}
	rb, err := exec.RollbackRun(context.Background(), "run_sse_1", "ops-sse", "rollback SSE")
	if err != nil {
		t.Fatalf("RollbackRun SSE failed: %v", err)
	}
	if rb.Status != string(saga.RunCompensated) || rb.DlqCount != 0 {
		t.Fatalf("expected COMPENSATED dlq=0, got status=%s dlq=%d", rb.Status, rb.DlqCount)
	}
	mu.Lock()
	defer mu.Unlock()
	if balance != 0 {
		t.Fatalf("expected SSE rollback to restore balance=0, got %d", balance)
	}
}

func TestBlocker1_PreWireErrorsMarkFailedAndCorrupt200MarksUnknown(t *testing.T) {
	t.Run("pre_wire_template_error_marks_failed_non_dispatched", func(t *testing.T) {
		var wireHits int
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			wireHits++
			w.WriteHeader(http.StatusOK)
		}))
		defer srv.Close()

		manifest := &ocs.Manifest{
			APIVersion: ocs.APIVersion,
			Kind:       ocs.Kind,
			Metadata:   ocs.Metadata{Name: "prewire.bad_tmpl", Version: "0.1.0"},
			Spec: ocs.Spec{
				Reversibility: ocs.ReversibilityReversible,
				Driver:        ocs.DriverHTTP,
				InputSchema:   map[string]any{"type": "object"},
				Forward: &ocs.Operation{
					TimeoutMs: 1000,
					Method:    http.MethodPost,
					URL:       srv.URL + "/items/{{ .input.missing_required_field }}",
				},
			},
		}
		manifests := map[string]*ocs.Manifest{manifest.Metadata.Name: manifest}
		polCfg := &policy.Config{
			APIVersion:    "policy.sagad.io/v1alpha1",
			Version:       "1",
			DefaultAction: "deny",
			Rules:         []policy.Rule{{ID: "allow-pre", Tool: manifest.Metadata.Name, Action: policy.ActionAllow}},
		}
		exec, _, _, store := newTestSQLiteGateway(t, manifests, polCfg, gateway.AuthConfig{})
		_, callErr := exec.ExecuteToolCall(context.Background(), gateway.CallRequest{
			RunID:    "run_prewire",
			AgentID:  "agent-p",
			ToolName: manifest.Metadata.Name,
			Input:    map[string]any{},
		})
		if callErr == nil || !runner.IsProvenNonDispatchedError(callErr) {
			t.Fatalf("expected proven non-dispatched error, got %v", callErr)
		}
		if wireHits != 0 {
			t.Fatalf("expected 0 wire hits on pre-wire template error, got %d", wireHits)
		}
		var step *ledger.Step
		if err := store.WithTx(context.Background(), func(tx ledger.Tx) error {
			var err error
			step, err = tx.GetStep(context.Background(), "run_prewire", 1)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		if saga.StepState(step.State) != saga.StateFailed || !saga.IsProvenNonDispatched(step.OutputJSON) {
			t.Fatalf("expected FAILED (proven_non_dispatched), got state=%s output=%s", step.State, string(step.OutputJSON))
		}
		rb, err := exec.RollbackRun(context.Background(), "run_prewire", "ops-pre", "rollback prewire")
		if err != nil {
			t.Fatal(err)
		}
		if rb.Status != string(saga.RunCompensated) || rb.DlqCount != 0 {
			t.Fatalf("expected COMPENSATED dlq=0 for proven non-dispatched failure, got status=%s dlq=%d", rb.Status, rb.DlqCount)
		}
	})

	t.Run("http_200_corrupt_json_after_write_marks_unknown", func(t *testing.T) {
		var balance int64
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			balance -= 100
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"id":"cbtxn_trunc"`))
		}))
		defer srv.Close()

		manifest := &ocs.Manifest{
			APIVersion: ocs.APIVersion,
			Kind:       ocs.Kind,
			Metadata:   ocs.Metadata{Name: "http.corrupt200", Version: "0.1.0"},
			Spec: ocs.Spec{
				Reversibility: ocs.ReversibilityReversible,
				Driver:        ocs.DriverHTTP,
				InputSchema:   map[string]any{"type": "object"},
				Forward: &ocs.Operation{
					TimeoutMs: 1000,
					Method:    http.MethodPost,
					URL:       srv.URL + "/apply",
					Extract:   map[string]string{"txn_id": "$.id"},
				},
			},
		}
		manifests := map[string]*ocs.Manifest{manifest.Metadata.Name: manifest}
		polCfg := &policy.Config{
			APIVersion:    "policy.sagad.io/v1alpha1",
			Version:       "1",
			DefaultAction: "deny",
			Rules:         []policy.Rule{{ID: "allow-c", Tool: manifest.Metadata.Name, Action: policy.ActionAllow}},
		}
		exec, _, _, store := newTestSQLiteGateway(t, manifests, polCfg, gateway.AuthConfig{})
		_, callErr := exec.ExecuteToolCall(context.Background(), gateway.CallRequest{
			RunID:    "run_corrupt",
			AgentID:  "agent-c",
			ToolName: manifest.Metadata.Name,
			Input:    map[string]any{},
		})
		if callErr == nil || runner.IsProvenNonDispatchedError(callErr) {
			t.Fatalf("expected indeterminate error for corrupt 200 JSON, got %v", callErr)
		}
		var step *ledger.Step
		if err := store.WithTx(context.Background(), func(tx ledger.Tx) error {
			var err error
			step, err = tx.GetStep(context.Background(), "run_corrupt", 1)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		if saga.StepState(step.State) != saga.StateUnknown {
			t.Fatalf("expected UNKNOWN state on corrupt 200 JSON, got %s", step.State)
		}
		if balance != -100 {
			t.Fatalf("expected balance -100, got %d", balance)
		}
	})
}

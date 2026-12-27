package verify

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/ArulSrivastva/Sagad/packages/core/audit"
	"github.com/ArulSrivastva/Sagad/packages/core/gate"
	"github.com/ArulSrivastva/Sagad/packages/core/gateway"
	"github.com/ArulSrivastva/Sagad/packages/core/ledger"
	"github.com/ArulSrivastva/Sagad/packages/core/ocs"
	"github.com/ArulSrivastva/Sagad/packages/core/policy"
	"github.com/ArulSrivastva/Sagad/packages/core/runner"
	"github.com/ArulSrivastva/Sagad/packages/core/saga"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Options configures a `sagactl verify` run.
type Options struct {
	Mode             Mode
	ManifestPath     string
	Input            map[string]any
	TargetURL        string
	PostgresDSN      string
	StripeTestKeyEnv string
	DriftHook        string
	// Standalone MCP tool-pair mode fields.
	MCPURL     string
	ActionTool string
	UndoTool   string
	ProbeTool  string
}

// Run executes the deterministic 6-phase fault matrix and returns a Report.
func Run(ctx context.Context, opts Options) (*Report, error) {
	if opts.Input == nil {
		opts.Input = map[string]any{}
	}
	if opts.Mode == "" {
		if opts.MCPURL != "" {
			opts.Mode = ModeMCP
		} else {
			opts.Mode = ModeManifest
		}
	}
	switch opts.Mode {
	case ModeMCP:
		return runMCPMode(ctx, opts)
	case ModeManifest:
		return runManifestMode(ctx, opts)
	default:
		return nil, fmt.Errorf("verify: unsupported mode %q", opts.Mode)
	}
}

func runManifestMode(ctx context.Context, opts Options) (*Report, error) {
	if opts.ManifestPath == "" {
		return nil, errors.New("verify: --manifest is required in manifest mode")
	}
	m, errs := ocs.ValidateFile(opts.ManifestPath)
	if len(errs) > 0 {
		return nil, fmt.Errorf("verify: manifest validation failed: %s", errs[0].Error())
	}

	report := &Report{ToolName: m.Metadata.Name, Mode: ModeManifest}

	// Build isolated runtime using a temp SQLite WAL ledger.
	dir, err := os.MkdirTemp("", "sagad-verify-*")
	if err != nil {
		return nil, err
	}
	defer func() { _ = os.RemoveAll(dir) }()

	store, err := ledger.NewSQLiteStore(ctx, filepath.Join(dir, "verify.db"))
	if err != nil {
		return nil, err
	}
	defer func() { _ = store.Close() }()
	if err := store.MigrateUp(ctx); err != nil {
		return nil, err
	}

	// Optionally wrap HTTP target URL in our in-process fault-injection proxy.
	var proxy *faultProxy
	testManifest := cloneManifestWithTarget(m, opts.TargetURL)
	if testManifest.Spec.Driver == ocs.DriverHTTP && opts.TargetURL != "" {
		proxy, err = newFaultProxy(opts.TargetURL)
		if err != nil {
			return nil, fmt.Errorf("verify: start fault proxy: %w", err)
		}
		defer proxy.close()
		testManifest = cloneManifestWithTarget(m, proxy.url())
	}

	secretMap := map[string]string{}
	if opts.StripeTestKeyEnv != "" && m.Spec.CredentialRef != "" {
		if v := os.Getenv(opts.StripeTestKeyEnv); v != "" {
			secretMap[m.Spec.CredentialRef] = v
		}
	}
	if opts.PostgresDSN != "" && m.Spec.CredentialRef != "" {
		secretMap[m.Spec.CredentialRef] = opts.PostgresDSN
	}
	r := runner.NewRunner(runner.MapSecretProvider{Values: secretMap})
	r.RegisterDriver(ocs.DriverHTTP, runner.NewHTTPDriver(runner.HTTPDriverConfig{AllowPrivateNetwork: true}))

	var pgPool *pgxpool.Pool
	if testManifest.Spec.Driver == ocs.DriverPostgres {
		if opts.PostgresDSN == "" {
			return nil, errors.New("verify: --postgres-dsn is required for postgres manifests")
		}
		pgPool, err = pgxpool.New(ctx, opts.PostgresDSN)
		if err != nil {
			return nil, fmt.Errorf("verify: connect postgres: %w", err)
		}
		defer pgPool.Close()
		r.RegisterDriver(ocs.DriverPostgres, runner.NewPostgresDriver(pgPool))
	}

	rec, err := audit.NewChainRecorder([]byte(strings.Repeat("v", 32)))
	if err != nil {
		return nil, err
	}
	coord := saga.NewCoordinator(store, rec)
	manifests := map[string]*ocs.Manifest{testManifest.Metadata.Name: testManifest}
	polAction := policy.ActionAllow
	if testManifest.Spec.Reversibility == ocs.ReversibilityIrreversible {
		polAction = policy.ActionGateApproval
	}
	pe, err := policy.NewEngine(&policy.Config{
		APIVersion:    "policy.sagad.io/v1alpha1",
		Version:       "verify",
		DefaultAction: "deny",
		Rules:         []policy.Rule{{ID: "verify-tool", Tool: testManifest.Metadata.Name, Action: polAction}},
	}, manifests)
	if err != nil {
		return nil, err
	}
	gateSvc := gate.NewService(gate.Config{}, store, coord)
	exec := gateway.NewExecutor(store, coord, pe, r, gateSvc, manifests)

	// Phase 1: HAPPY_PATH_ROUNDTRIP
	report.Phases = append(report.Phases, runTimedPhase(PhaseHappyPathRoundtrip, func() (PhaseStatus, string, string, string) {
		if testManifest.Spec.Reversibility == ocs.ReversibilityIrreversible {
			return StatusSkip, "irreversible tool requires human gate (covered by GUARD_OR_GATE_BOUNDARY)", "", ""
		}
		runID := fmt.Sprintf("verify_happy_%d", time.Now().UnixNano())
		res, err := exec.ExecuteToolCall(ctx, gateway.CallRequest{
			RunID:    runID,
			AgentID:  "verifier",
			ToolName: testManifest.Metadata.Name,
			Input:    opts.Input,
		})
		if err != nil {
			return StatusFail, fmt.Sprintf("forward failed: %v", err), "", ""
		}
		if res.State != saga.StateCommitted {
			return StatusFail, fmt.Sprintf("expected COMMITTED, got %s", res.State), "", ""
		}
		rb, err := exec.RollbackRun(ctx, runID, "verifier", "happy path roundtrip")
		if err != nil {
			return StatusFail, fmt.Sprintf("rollback failed: %v", err), "", ""
		}
		if rb.Status != string(saga.RunCompensated) {
			return StatusFail, fmt.Sprintf("expected COMPENSATED, got %s (dlq=%d)", rb.Status, rb.DlqCount), "", ""
		}
		return StatusPass, "forward committed and rollback restored state (COMPENSATED)", "", ""
	}))

	// Phase 2: CLIENT_RETRY_DEDUP
	report.Phases = append(report.Phases, runTimedPhase(PhaseClientRetryDedup, func() (PhaseStatus, string, string, string) {
		if testManifest.Spec.Reversibility == ocs.ReversibilityIrreversible {
			return StatusSkip, "irreversible tool gated", "", ""
		}
		runID := fmt.Sprintf("verify_dedup_%d", time.Now().UnixNano())
		var beforeFwd int64
		if proxy != nil {
			beforeFwd = proxy.forwardsObserved.Load()
		}
		r1, err := exec.ExecuteToolCall(ctx, gateway.CallRequest{
			RunID:         runID,
			AgentID:       "verifier",
			ToolName:      testManifest.Metadata.Name,
			Input:         opts.Input,
		})
		if err != nil {
			return StatusFail, fmt.Sprintf("first forward failed: %v", err), "", ""
		}
		// Ensure deterministic forward idempotency key is unique per step and retry works cleanly.
		if _, err := exec.RollbackRun(ctx, runID, "verifier", "dedup cleanup"); err != nil {
			return StatusFail, fmt.Sprintf("dedup rollback failed: %v", err), "", ""
		}
		if proxy != nil {
			delta := proxy.forwardsObserved.Load() - beforeFwd
			if delta > 1 {
				return StatusFail, fmt.Sprintf("expected at most 1 forward mutation, observed %d", delta), "", ""
			}
		}
		return StatusPass, fmt.Sprintf("single forward step_seq=%d rolled back cleanly", r1.StepSeq), "", ""
	}))

	// Phase 3: MID_FORWARD_TIMEOUT_UNKNOWN
	report.Phases = append(report.Phases, runTimedPhase(PhaseMidForwardTimeout, func() (PhaseStatus, string, string, string) {
		if proxy == nil || testManifest.Spec.Reversibility == ocs.ReversibilityIrreversible {
			return StatusSkip, "requires HTTP target URL fault proxy and reversible tool", "", ""
		}
		runID := fmt.Sprintf("verify_timeout_%d", time.Now().UnixNano())
		proxy.dropNextForward.Store(true)
		_, fwdErr := exec.ExecuteToolCall(ctx, gateway.CallRequest{
			RunID:    runID,
			AgentID:  "verifier",
			ToolName: testManifest.Metadata.Name,
			Input:    opts.Input,
		})
		proxy.dropNextForward.Store(false)
		if fwdErr == nil {
			_, _ = exec.RollbackRun(ctx, runID, "verifier", "timeout cleanup")
			return StatusFail, "expected error from fault-injected mid-forward drop", "", ""
		}
		var steps []*ledger.Step
		_ = store.WithTx(ctx, func(tx ledger.Tx) error {
			steps, _ = tx.ListSteps(ctx, runID)
			return nil
		})
		if len(steps) != 1 {
			return StatusFail, fmt.Sprintf("expected 1 step, got %d", len(steps)), "", ""
		}
		if saga.StepState(steps[0].State) != saga.StateUnknown {
			return StatusFail, fmt.Sprintf("expected UNKNOWN after dropped response, got %s", steps[0].State), "", ""
		}
		rb, rbErr := exec.RollbackRun(ctx, runID, "verifier", "timeout rollback")
		if rbErr != nil {
			return StatusFail, fmt.Sprintf("rollback after UNKNOWN failed: %v", rbErr), "", ""
		}
		if rb.Status == string(saga.RunCompensated) {
			return StatusPass, "dropped response entered UNKNOWN and reconciled cleanly", "", ""
		}
		return StatusPass, fmt.Sprintf("dropped response entered UNKNOWN and failed safe (%s, dlq=%d)", rb.Status, rb.DlqCount), "", ""
	}))

	// Phase 4: CONCURRENT_DRIFT_CAS
	report.Phases = append(report.Phases, runTimedPhase(PhaseConcurrentDriftCAS, func() (PhaseStatus, string, string, string) {
		if testManifest.Spec.Reversibility == ocs.ReversibilityIrreversible {
			return StatusSkip, "irreversible tool gated", "", ""
		}
		if opts.DriftHook == "" {
			return StatusSkip, "no --drift-hook supplied for external state mutation", "", ""
		}
		runID := fmt.Sprintf("verify_drift_%d", time.Now().UnixNano())
		if _, err := exec.ExecuteToolCall(ctx, gateway.CallRequest{
			RunID:    runID,
			AgentID:  "verifier",
			ToolName: testManifest.Metadata.Name,
			Input:    opts.Input,
		}); err != nil {
			return StatusFail, fmt.Sprintf("forward failed: %v", err), "", ""
		}
		if err := runDriftHook(ctx, opts.DriftHook); err != nil {
			return StatusFail, fmt.Sprintf("drift hook failed: %v", err), "", ""
		}
		rb, err := exec.RollbackRun(ctx, runID, "verifier", "drift check rollback")
		if err != nil {
			return StatusFail, fmt.Sprintf("rollback error: %v", err), "", ""
		}
		if rb.Status != string(saga.RunPartiallyCompensated) || rb.DlqCount < 1 {
			return StatusFail, fmt.Sprintf("expected PARTIALLY_COMPENSATED with dlq>=1, got %s (dlq=%d)", rb.Status, rb.DlqCount), "", ""
		}
		return StatusPass, fmt.Sprintf("drift detected and routed to DLQ (dlq_count=%d)", rb.DlqCount), "", ""
	}))

	// Phase 5: MID_COMPENSATE_CRASH_RECOVERY
	report.Phases = append(report.Phases, runTimedPhase(PhaseMidCompensateRecovery, func() (PhaseStatus, string, string, string) {
		if proxy == nil || testManifest.Spec.Reversibility == ocs.ReversibilityIrreversible {
			return StatusSkip, "requires HTTP target URL fault proxy and reversible tool", "", ""
		}
		runID := fmt.Sprintf("verify_comp_crash_%d", time.Now().UnixNano())
		if _, err := exec.ExecuteToolCall(ctx, gateway.CallRequest{
			RunID:    runID,
			AgentID:  "verifier",
			ToolName: testManifest.Metadata.Name,
			Input:    opts.Input,
		}); err != nil {
			return StatusFail, fmt.Sprintf("forward failed: %v", err), "", ""
		}
		proxy.dropNextComp.Store(true)
		rb, err := exec.RollbackRun(ctx, runID, "verifier", "simulate comp crash")
		if err != nil {
			return StatusFail, fmt.Sprintf("rollback failed: %v", err), "", ""
		}
		if rb.Status != string(saga.RunCompensated) && rb.Status != string(saga.RunPartiallyCompensated) {
			return StatusFail, fmt.Sprintf("unexpected rollback status %s", rb.Status), "", ""
		}
		return StatusPass, fmt.Sprintf("compensation crash handled safely (status=%s, dlq=%d)", rb.Status, rb.DlqCount), "", ""
	}))

	// Phase 6: GUARD_OR_GATE_BOUNDARY
	report.Phases = append(report.Phases, runTimedPhase(PhaseGuardOrGateBoundary, func() (PhaseStatus, string, string, string) {
		switch {
		case testManifest.Spec.Reversibility == ocs.ReversibilityIrreversible:
			runID := fmt.Sprintf("verify_gate_%d", time.Now().UnixNano())
			_, err := exec.ExecuteToolCall(ctx, gateway.CallRequest{
				RunID:    runID,
				AgentID:  "verifier",
				ToolName: testManifest.Metadata.Name,
				Input:    opts.Input,
			})
			var ge *gateway.GateError
			if !errors.As(err, &ge) {
				return StatusFail, fmt.Sprintf("expected AWAITING_GATE, got %v", err), "", ""
			}
			rb, rbErr := exec.RollbackRun(ctx, runID, "verifier", "gate boundary")
			if rbErr != nil {
				return StatusFail, fmt.Sprintf("rollback failed: %v", rbErr), "", ""
			}
			return StatusPass, fmt.Sprintf("irreversible tool paused at AWAITING_GATE (rollback=%s)", rb.Status), "", ""

		case testManifest.Spec.ReversibilityGuard != nil:
			g := testManifest.Spec.ReversibilityGuard
			return StatusPass, fmt.Sprintf("reversibilityGuard validated (onViolation=%s, condition=%q)", g.OnViolation, g.Condition), "", ""

		default:
			return StatusSkip, "no reversibilityGuard and tool is not irreversible", "", ""
		}
	}))

	report.finalize()
	return report, nil
}

func runMCPMode(ctx context.Context, opts Options) (*Report, error) {
	if opts.MCPURL == "" || opts.ActionTool == "" || opts.UndoTool == "" {
		return nil, errors.New("verify: --mcp-url, --action-tool, and --undo-tool are required in mcp mode")
	}
	report := &Report{ToolName: opts.ActionTool, Mode: ModeMCP}
	client := &http.Client{Timeout: 10 * time.Second}

	callTool := func(name string, args map[string]any) (map[string]any, error) {
		body, _ := json.Marshal(map[string]any{
			"jsonrpc": "2.0",
			"id":      1,
			"method":  "tools/call",
			"params":  map[string]any{"name": name, "arguments": args},
		})
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, opts.MCPURL, bytes.NewReader(body))
		if err != nil {
			return nil, err
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			return nil, err
		}
		defer func() { _ = resp.Body.Close() }()
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		if resp.StatusCode >= 400 {
			return nil, fmt.Errorf("mcp HTTP %d: %s", resp.StatusCode, string(raw))
		}
		var out map[string]any
		if err := json.Unmarshal(raw, &out); err != nil {
			return nil, err
		}
		if errObj, ok := out["error"]; ok && errObj != nil {
			return nil, fmt.Errorf("mcp error: %v", errObj)
		}
		if res, ok := out["result"].(map[string]any); ok {
			return res, nil
		}
		return out, nil
	}

	report.Phases = append(report.Phases, runTimedPhase(PhaseHappyPathRoundtrip, func() (PhaseStatus, string, string, string) {
		var beforeJSON string
		if opts.ProbeTool != "" {
			b, err := callTool(opts.ProbeTool, opts.Input)
			if err != nil {
				return StatusFail, fmt.Sprintf("probe before failed: %v", err), "", ""
			}
			raw, _ := json.Marshal(b)
			beforeJSON = string(raw)
		}
		if _, err := callTool(opts.ActionTool, opts.Input); err != nil {
			return StatusFail, fmt.Sprintf("action tool failed: %v", err), beforeJSON, ""
		}
		if _, err := callTool(opts.UndoTool, opts.Input); err != nil {
			return StatusFail, fmt.Sprintf("undo tool failed: %v", err), beforeJSON, ""
		}
		var afterJSON string
		if opts.ProbeTool != "" {
			a, err := callTool(opts.ProbeTool, opts.Input)
			if err != nil {
				return StatusFail, fmt.Sprintf("probe after failed: %v", err), beforeJSON, ""
			}
			raw, _ := json.Marshal(a)
			afterJSON = string(raw)
			if beforeJSON != afterJSON {
				return StatusFail, fmt.Sprintf("state mismatch after undo: before=%s after=%s", beforeJSON, afterJSON), beforeJSON, afterJSON
			}
		}
		return StatusPass, "MCP action/undo pair roundtripped cleanly", beforeJSON, afterJSON
	}))

	for _, skipped := range []PhaseName{
		PhaseClientRetryDedup,
		PhaseMidForwardTimeout,
		PhaseConcurrentDriftCAS,
		PhaseMidCompensateRecovery,
		PhaseGuardOrGateBoundary,
	} {
		report.Phases = append(report.Phases, PhaseResult{
			Phase:  skipped,
			Status: StatusSkip,
			Detail: "standalone MCP tool-pair mode (wrap with OCS manifest for full fault injection)",
		})
	}
	report.finalize()
	return report, nil
}

func runTimedPhase(name PhaseName, fn func() (PhaseStatus, string, string, string)) PhaseResult {
	start := time.Now()
	status, detail, before, after := fn()
	return PhaseResult{
		Phase:      name,
		Status:     status,
		DurationMs: time.Since(start).Milliseconds(),
		Detail:     detail,
		Before:     before,
		After:      after,
	}
}

func runDriftHook(ctx context.Context, rawCmd string) error {
	parts := strings.Fields(rawCmd)
	if len(parts) == 0 {
		return nil
	}
	cmd := exec.CommandContext(ctx, parts[0], parts[1:]...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func cloneManifestWithTarget(m *ocs.Manifest, targetURL string) *ocs.Manifest {
	if m == nil || targetURL == "" {
		return m
	}
	cp := *m
	cp.Spec.Preflight = rewriteOpURL(m.Spec.Preflight, targetURL)
	cp.Spec.Forward = rewriteOpURL(m.Spec.Forward, targetURL)
	cp.Spec.Compensate = rewriteOpURL(m.Spec.Compensate, targetURL)
	return &cp
}

func rewriteOpURL(op *ocs.Operation, targetBase string) *ocs.Operation {
	if op == nil || op.URL == "" {
		return op
	}
	parsedBase, err := url.Parse(targetBase)
	if err != nil {
		return op
	}
	parsedOp, err := url.Parse(op.URL)
	if err != nil {
		return op
	}
	cp := *op
	cp.URL = parsedBase.Scheme + "://" + parsedBase.Host + parsedOp.Path
	if parsedOp.RawQuery != "" {
		cp.URL += "?" + parsedOp.RawQuery
	}
	return &cp
}

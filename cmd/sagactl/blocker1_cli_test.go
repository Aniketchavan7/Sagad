package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestCompiledBinariesUnknownRollbackAndDemoRegression(t *testing.T) {
	tmp := t.TempDir()
	ext := ""
	if runtime.GOOS == "windows" {
		ext = ".exe"
	}
	sagactlBin := filepath.Join(tmp, "sagactl"+ext)
	sagadBin := filepath.Join(tmp, "sagad"+ext)
	rootDir := filepath.Join("..", "..")
	//nolint:gosec // builds repo CLI inside isolated t.TempDir()
	if out, err := exec.CommandContext(context.Background(), "go", "build", "-o", sagactlBin, filepath.Join(rootDir, "cmd", "sagactl")).CombinedOutput(); err != nil {
		t.Fatalf("build sagactl: %v\n%s", err, string(out))
	}
	//nolint:gosec // builds repo daemon inside isolated t.TempDir()
	if out, err := exec.CommandContext(context.Background(), "go", "build", "-o", sagadBin, filepath.Join(rootDir, "cmd", "sagad")).CombinedOutput(); err != nil {
		t.Fatalf("build sagad: %v\n%s", err, string(out))
	}

	// 1. Compiled sagactl demo MUST fail MID_COMPENSATE_CRASH_RECOVERY on lying no-op undo and pass on fixed undo.
	//nolint:gosec // executes just-built sagactl test binary
	demoCmd := exec.CommandContext(context.Background(), sagactlBin, "demo")
	demoOut, demoErr := demoCmd.CombinedOutput()
	if demoErr != nil {
		t.Fatalf("sagactl demo exited non-zero: %v\n%s", demoErr, string(demoOut))
	}
	demoStr := string(demoOut)
	parts := strings.Split(demoStr, "[2/2]")
	if len(parts) != 2 {
		t.Fatalf("expected [1/2] and [2/2] demo sections, got:\n%s", demoStr)
	}
	if !strings.Contains(parts[0], "MID_COMPENSATE_CRASH_RECOVERY    FAIL") {
		t.Fatalf("expected [1/2] broken target to FAIL MID_COMPENSATE_CRASH_RECOVERY:\n%s", parts[0])
	}
	if !strings.Contains(parts[1], "MID_COMPENSATE_CRASH_RECOVERY    PASS") {
		t.Fatalf("expected [2/2] honest target to PASS MID_COMPENSATE_CRASH_RECOVERY:\n%s", parts[1])
	}

	// 2. Boot compiled sagad and verify compiled sagactl rollback exits 2 on HTTP 524 and >4 MiB 200 after write.
	var mu sync.Mutex
	var balance int64
	mode := "http524"
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if r.Method == http.MethodGet {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"id": "cus_cli", "balance": balance})
			return
		}
		_ = r.ParseForm()
		amt, _ := strconv.ParseInt(r.FormValue("amount"), 10, 64)
		balance += amt
		w.Header().Set("Content-Type", "application/json")
		switch mode {
		case "http524":
			w.WriteHeader(524)
			_, _ = w.Write([]byte(`{"error":"timeout"}`))
		case "oversized200":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"id":"big","pad":"` + strings.Repeat("z", 5<<20) + `"}`))
		default:
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"id":"ok"}`))
		}
	}))
	defer upstream.Close()

	manifestsDir := filepath.Join(tmp, "manifests")
	if err := os.MkdirAll(manifestsDir, 0o750); err != nil {
		t.Fatal(err)
	}
	manifest := fmt.Sprintf(`apiVersion: ocs.sagad.io/v1alpha1
kind: Compensator
metadata:
  name: cli.stripe.credit
  version: 0.1.0
spec:
  reversibility: reversible
  driver: http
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
      Content-Type: "application/x-www-form-urlencoded"
    bodyTemplate: "amount=-{{ .input.amount_cents }}"
    extract:
      txn_id: "$.id"
  compensate:
    timeoutMs: 2000
    method: POST
    url: "%s/v1/customers/{{ .input.customer_id }}/balance_transactions"
    headers:
      Content-Type: "application/x-www-form-urlencoded"
    bodyTemplate: "amount={{ .input.amount_cents }}"
    extract:
      rev_id: "$.id"
`, upstream.URL, upstream.URL, upstream.URL)
	if err := os.WriteFile(filepath.Join(manifestsDir, "credit.yaml"), []byte(manifest), 0o600); err != nil {
		t.Fatal(err)
	}
	policyPath := filepath.Join(tmp, "policy.yaml")
	if err := os.WriteFile(policyPath, []byte("apiVersion: policy.sagad.io/v1alpha1\nversion: \"1\"\ndefaultAction: deny\nrules:\n  - id: allow-cli\n    tool: cli.stripe.credit\n    action: ALLOW\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	freeAddr := func() string {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		addr := l.Addr().String()
		_ = l.Close()
		return addr
	}
	agentAddr := freeAddr()
	adminAddr := freeAddr()
	dbPath := filepath.Join(tmp, "cli.db")

	sagadCtx, cancelSagad := context.WithCancel(context.Background())
	defer cancelSagad()
	//nolint:gosec // executes just-built sagad test binary with local test flags
	sagadCmd := exec.CommandContext(sagadCtx, sagadBin,
		"--db-driver=sqlite",
		"--db-dsn="+dbPath,
		"--manifests="+manifestsDir,
		"--policy="+policyPath,
		"--agent-addr="+agentAddr,
		"--admin-addr="+adminAddr,
		"--allow-private-network",
	)
	sagadCmd.Env = append(os.Environ(),
		"SAGAD_AUDIT_KEY=cli-e2e-audit-key-32bytes-minimum!",
		"SAGAD_AGENT_TOKEN=cli-agent-tok",
		"SAGAD_OPERATOR_TOKEN=cli-op-tok",
	)
	if err := sagadCmd.Start(); err != nil {
		t.Fatalf("start sagad: %v", err)
	}
	defer func() {
		cancelSagad()
		_ = sagadCmd.Wait()
	}()

	hc := &http.Client{Timeout: 2 * time.Second}
	ready := false
	for i := 0; i < 60; i++ {
		if resp, err := hc.Get("http://" + agentAddr + "/healthz"); err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				ready = true
				break
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !ready {
		t.Fatal("compiled sagad never became ready")
	}

	for _, tc := range []struct {
		mode  string
		runID string
	}{
		{"http524", "run_cli_524"},
		{"oversized200", "run_cli_200big"},
	} {
		mu.Lock()
		mode = tc.mode
		balance = 0
		mu.Unlock()

		rpcBody, _ := json.Marshal(map[string]any{
			"jsonrpc": "2.0",
			"id":      1,
			"method":  "tools/call",
			"params": map[string]any{
				"name":      "cli.stripe.credit",
				"arguments": map[string]any{"customer_id": "cus_cli", "amount_cents": 4500},
			},
		})
		req, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, "http://"+agentAddr+"/mcp", bytes.NewReader(rpcBody))
		req.Header.Set("Authorization", "Bearer cli-agent-tok")
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("MCP-Protocol-Version", "2026-07-28")
		req.Header.Set("Mcp-Method", "tools/call")
		req.Header.Set("Mcp-Name", "cli.stripe.credit")
		req.Header.Set("X-Sagad-Run-ID", tc.runID)
		resp, err := hc.Do(req)
		if err != nil {
			t.Fatalf("%s POST /mcp failed: %v", tc.mode, err)
		}
		_ = resp.Body.Close()

		//nolint:gosec // executes just-built sagactl test binary
		rbCmd := exec.CommandContext(context.Background(), sagactlBin, "rollback", tc.runID, "--admin-addr", adminAddr, "--operator", "cli-op", "--reason", tc.mode)
		rbCmd.Env = append(os.Environ(), "SAGAD_OPERATOR_TOKEN=cli-op-tok")
		out, rbErr := rbCmd.CombinedOutput()
		var exitErr *exec.ExitError
		if !errors.As(rbErr, &exitErr) || exitErr.ExitCode() != 2 {
			t.Fatalf("%s expected sagactl rollback exit 2, got err=%v output:\n%s", tc.mode, rbErr, string(out))
		}
		if strings.Contains(string(out), "status: COMPENSATED (dlq_count=0)") {
			t.Fatalf("%s FALSE COMPENSATED in CLI output:\n%s", tc.mode, string(out))
		}
		if !strings.Contains(string(out), "UNCERTAIN_WRITE_NOT_PROVEN_ABSENT") {
			t.Fatalf("%s expected UNCERTAIN_WRITE_NOT_PROVEN_ABSENT in CLI leftovers output:\n%s", tc.mode, string(out))
		}
	}
}

package verify

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

func TestBlocker3_VerifyMCPModeStreamableHTTPSessionAndSSE(t *testing.T) {
	newStrictStreamableServer := func(isErrOnAction bool) *httptest.Server {
		var mu sync.Mutex
		balance := 0
		sawInit := false
		sawInitialized := false

		return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			accept := r.Header.Get("Accept")
			if !strings.Contains(accept, "application/json") || !strings.Contains(accept, "text/event-stream") {
				http.Error(w, fmt.Sprintf("Not Acceptable: missing Accept application/json, text/event-stream (got %q)", accept), http.StatusNotAcceptable)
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
				w.Header().Set("Mcp-Session-Id", "verify_sess_1")
				w.Header().Set("Content-Type", "text/event-stream")
				payload, _ := json.Marshal(map[string]any{
					"jsonrpc": "2.0",
					"id":      req.ID,
					"result": map[string]any{
						"protocolVersion": "2025-11-25",
						"capabilities":    map[string]any{"tools": map[string]any{}},
						"serverInfo":      map[string]any{"name": "strict-streamable-mcp", "version": "1.0"},
					},
				})
				_, _ = fmt.Fprintf(w, "event: message\ndata: %s\n\n", payload)
			case "notifications/initialized":
				if r.Header.Get("Mcp-Session-Id") != "verify_sess_1" {
					http.Error(w, "missing session id", http.StatusBadRequest)
					return
				}
				mu.Lock()
				sawInitialized = true
				mu.Unlock()
				w.WriteHeader(http.StatusAccepted)
			case "tools/call":
				mu.Lock()
				ready := sawInit && sawInitialized && r.Header.Get("Mcp-Session-Id") == "verify_sess_1"
				mu.Unlock()
				if !ready {
					http.Error(w, "missing initialize/notifications/initialized or Mcp-Session-Id", http.StatusBadRequest)
					return
				}
				name, _ := req.Params["name"].(string)
				mu.Lock()
				isErr := false
				switch name {
				case "acct.credit":
					if isErrOnAction {
						isErr = true
					} else {
						balance += 100
					}
				case "acct.undo":
					balance -= 100
				}
				curBal := balance
				mu.Unlock()

				resPayload, _ := json.Marshal(map[string]any{
					"jsonrpc": "2.0",
					"id":      req.ID,
					"result": map[string]any{
						"structuredContent": map[string]any{"balance": curBal},
						"content":           []map[string]any{{"type": "text", "text": fmt.Sprintf(`{"balance":%d}`, curBal)}},
						"isError":           isErr,
					},
				})
				w.Header().Set("Content-Type", "text/event-stream")
				_, _ = fmt.Fprintf(w, "event: message\ndata: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/log\",\"params\":{\"msg\":\"working\"}}\n\nevent: message\ndata: %s\n\n", resPayload)
			default:
				http.Error(w, "unsupported method", http.StatusBadRequest)
			}
		}))
	}

	t.Run("honest_sse_streamable_server_passes", func(t *testing.T) {
		srv := newStrictStreamableServer(false)
		defer srv.Close()

		rep, err := Run(context.Background(), Options{
			Mode:       ModeMCP,
			MCPURL:     srv.URL,
			ActionTool: "acct.credit",
			UndoTool:   "acct.undo",
			ProbeTool:  "acct.get",
			Input:      map[string]any{"amount": 100},
		})
		if err != nil {
			t.Fatalf("Run error: %v", err)
		}
		if !rep.AllPassed || rep.Passed != 1 {
			t.Fatalf("expected honest Streamable HTTP SSE MCP verify to PASS, got:\n%s", rep.FormatTable())
		}
	})

	t.Run("sse_isError_true_fails", func(t *testing.T) {
		srv := newStrictStreamableServer(true)
		defer srv.Close()

		rep, err := Run(context.Background(), Options{
			Mode:       ModeMCP,
			MCPURL:     srv.URL,
			ActionTool: "acct.credit",
			UndoTool:   "acct.undo",
			ProbeTool:  "acct.get",
			Input:      map[string]any{"amount": 100},
		})
		if err != nil {
			t.Fatalf("Run error: %v", err)
		}
		if rep.AllPassed || rep.Failed < 1 {
			t.Fatalf("expected SSE result.isError=true to FAIL, got:\n%s", rep.FormatTable())
		}
	})
}

package runner

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/ArulSrivastva/Sagad/packages/core/ocs"
)

type mcpSessionState struct {
	id    string
	proto string
}

// MCPDriver invokes upstream MCP servers (both 2026-07-28 and Streamable HTTP 2025-11-25)
// with the same SSRF dialer guard, secret scrubbing, drift checks, and indeterminate
// error semantics as HTTPDriver.
type MCPDriver struct {
	cfg      HTTPDriverConfig
	client   *http.Client
	mu       sync.Mutex
	sessions map[string]mcpSessionState // serverURL -> session
}

// NewMCPDriver constructs an SSRF-hardened upstream MCP Driver.
func NewMCPDriver(cfg HTTPDriverConfig) *MCPDriver {
	dialer := &net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}
	if !cfg.AllowPrivateNetwork {
		dialer.Control = ssrfDialControl
	}
	transport := &http.Transport{
		DialContext:           dialer.DialContext,
		TLSHandshakeTimeout:   5 * time.Second,
		ResponseHeaderTimeout: 10 * time.Second,
		MaxIdleConns:          16,
	}
	return &MCPDriver{
		cfg:      cfg,
		client:   &http.Client{Transport: transport},
		sessions: make(map[string]mcpSessionState),
	}
}

// Close sends best-effort DELETE session termination requests for cached MCP sessions.
func (d *MCPDriver) Close() error {
	d.mu.Lock()
	snapshot := make(map[string]mcpSessionState, len(d.sessions))
	for k, v := range d.sessions {
		snapshot[k] = v
		delete(d.sessions, k)
	}
	d.mu.Unlock()

	for serverURL, st := range snapshot {
		if st.id == "" {
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		req, err := http.NewRequestWithContext(ctx, http.MethodDelete, serverURL, nil)
		if err == nil {
			req.Header.Set("Mcp-Session-Id", st.id)
			if st.proto != "" {
				req.Header.Set("MCP-Protocol-Version", st.proto)
			}
			if resp, doErr := d.client.Do(req); doErr == nil {
				_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4*1024))
				_ = resp.Body.Close()
			}
		}
		cancel()
	}
	return nil
}

// ExecutePreflight calls the manifest's read-only upstream MCP preflight tool.
func (d *MCPDriver) ExecutePreflight(ctx context.Context, req ExecRequest) (*ExecResult, error) {
	return d.call(ctx, req.Manifest, req.Operation, req.Context, "preflight")
}

// ExecuteForward calls the manifest's mutating upstream MCP forward tool.
func (d *MCPDriver) ExecuteForward(ctx context.Context, req ExecRequest) (*ExecResult, error) {
	return d.call(ctx, req.Manifest, req.Operation, req.Context, "forward")
}

// ExecuteCompensate runs reversibilityGuard / strict_cas preflight checks before
// calling the manifest's upstream MCP compensate tool.
func (d *MCPDriver) ExecuteCompensate(ctx context.Context, req ExecRequest) (*ExecResult, error) {
	needPreflight := (req.Manifest.Spec.DriftCheck != nil && req.Manifest.Spec.DriftCheck.Mode == "strict_cas") ||
		req.Manifest.Spec.ReversibilityGuard != nil
	var curr *ExecResult
	if needPreflight {
		if req.Manifest.Spec.Preflight == nil {
			return nil, fmt.Errorf("%w: preflight required on mcp driver for driftCheck/reversibilityGuard", ErrDriftDetected)
		}
		var err error
		curr, err = d.call(ctx, req.Manifest, req.Manifest.Spec.Preflight, req.Context, "preflight")
		if err != nil {
			if errors.Is(err, ErrNonRetryable) {
				return nil, fmt.Errorf("%w: mcp preflight failed: %v", ErrDriftDetected, err)
			}
			return nil, err
		}
	}
	if g := req.Manifest.Spec.ReversibilityGuard; g != nil {
		ok, err := EvalConditionExpression(g.Condition, curr.Extracted, req.Context.Preflight, req.Context.Forward)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrGuardViolation, err)
		}
		if !ok {
			reason := g.Reason
			if reason == "" {
				reason = fmt.Sprintf("condition %q evaluated false", g.Condition)
			}
			return nil, fmt.Errorf("%w: %s", ErrGuardViolation, reason)
		}
	}
	if req.Manifest.Spec.DriftCheck != nil && req.Manifest.Spec.DriftCheck.Mode == "strict_cas" {
		ok, err := EvalConditionExpression(req.Manifest.Spec.DriftCheck.Expression, curr.Extracted, req.Context.Preflight, req.Context.Forward)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrDriftDetected, err)
		}
		if !ok {
			return nil, fmt.Errorf("%w: expression %q evaluated false", ErrDriftDetected, req.Manifest.Spec.DriftCheck.Expression)
		}
	}
	return d.call(ctx, req.Manifest, req.Operation, req.Context, "compensate")
}

func (d *MCPDriver) call(ctx context.Context, m *ocs.Manifest, op *ocs.Operation, tc TemplateContext, phase string) (*ExecResult, error) {
	serverURL := op.ServerURL
	if serverURL == "" {
		serverURL = op.URL
	}
	renderedURL, err := RenderTemplate(serverURL, tc)
	if err != nil {
		return nil, fmt.Errorf("%w: %w: render mcp serverUrl: %v", ErrPreDispatch, ErrNonRetryable, err)
	}
	if !strings.HasPrefix(renderedURL, "https://") && !strings.HasPrefix(renderedURL, "http://") {
		return nil, fmt.Errorf("%w: unsupported MCP URL scheme in %q", ErrSSRFBlocked, renderedURL)
	}
	toolName := strings.TrimSpace(op.ToolName)
	if toolName == "" {
		return nil, fmt.Errorf("%w: %w: mcp operation missing toolName", ErrPreDispatch, ErrNonRetryable)
	}

	args := map[string]any{}
	if strings.TrimSpace(op.ArgumentsTemplate) != "" {
		renderedArgs, err := RenderTemplate(op.ArgumentsTemplate, tc)
		if err != nil {
			return nil, fmt.Errorf("%w: %w: render mcp argumentsTemplate: %v", ErrPreDispatch, ErrNonRetryable, err)
		}
		if err := json.Unmarshal([]byte(renderedArgs), &args); err != nil {
			return nil, fmt.Errorf("%w: %w: mcp argumentsTemplate must render valid JSON object: %v", ErrPreDispatch, ErrNonRetryable, err)
		}
	} else if phase == "compensate" && len(tc.Forward) > 0 {
		args = tc.Forward
	} else if tc.Input != nil {
		args = tc.Input
	}

	headers := map[string]string{}
	for k, v := range op.Headers {
		rv, err := RenderTemplate(v, tc)
		if err != nil {
			return nil, fmt.Errorf("%w: %w: render mcp header %s: %v", ErrPreDispatch, ErrNonRetryable, k, err)
		}
		headers[k] = rv
	}

	callCtx, cancel := withOpTimeout(ctx, op.TimeoutMs)
	defer cancel()

	// Ensure Streamable HTTP / legacy session exists (or accept stateless 2026-07-28 servers).
	sess := d.ensureSession(callCtx, renderedURL, headers)

	bodyBytes, err := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "tools/call",
		"params": map[string]any{
			"name":      toolName,
			"arguments": args,
		},
	})
	if err != nil {
		return nil, fmt.Errorf("%w: %w: marshal mcp call: %v", ErrPreDispatch, ErrNonRetryable, err)
	}

	httpReq, err := http.NewRequestWithContext(callCtx, http.MethodPost, renderedURL, bytes.NewReader(bodyBytes))
	if err != nil {
		return nil, fmt.Errorf("%w: %w: %v", ErrPreDispatch, ErrNonRetryable, err)
	}
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("Accept", "application/json, text/event-stream")
	if sess.id != "" {
		httpReq.Header.Set("Mcp-Session-Id", sess.id)
		if sess.proto != "" {
			httpReq.Header.Set("MCP-Protocol-Version", sess.proto)
		}
	} else {
		httpReq.Header.Set("MCP-Protocol-Version", "2026-07-28")
		httpReq.Header.Set("Mcp-Method", "tools/call")
		httpReq.Header.Set("Mcp-Name", toolName)
	}
	for k, v := range headers {
		httpReq.Header.Set(k, v)
	}

	resp, err := d.client.Do(httpReq)
	if err != nil {
		var dnsErr *net.DNSError
		if errors.Is(err, ErrSSRFBlocked) {
			return nil, err
		}
		if errors.As(err, &dnsErr) {
			return nil, fmt.Errorf("%w: %w", ErrPreDispatch, err)
		}
		return nil, fmt.Errorf("%w: %w", ErrIndeterminateOutcome, err)
	}
	defer func() { _ = resp.Body.Close() }()

	respBody, err := io.ReadAll(io.LimitReader(resp.Body, maxHTTPResponseBytes+1))
	if err != nil {
		return nil, fmt.Errorf("%w: read mcp response: %w", ErrIndeterminateOutcome, err)
	}
	if len(respBody) > maxHTTPResponseBytes {
		return nil, fmt.Errorf("%w: %w: %w (%d byte limit)", ErrBodyTooLarge, ErrIndeterminateOutcome, ErrNonRetryable, maxHTTPResponseBytes)
	}
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		if isExplicitDefiniteRejection(op, resp.StatusCode) {
			return nil, fmt.Errorf("%w: %w: %w: mcp http %d from %s", ErrPermissionDenied, ErrDefiniteRejection, ErrNonRetryable, resp.StatusCode, renderedURL)
		}
		return nil, fmt.Errorf("%w: %w: %w: mcp http %d from %s", ErrPermissionDenied, ErrIndeterminateOutcome, ErrNonRetryable, resp.StatusCode, renderedURL)
	}
	if resp.StatusCode >= 400 {
		if isRetryableHTTPStatus(m, resp.StatusCode) {
			return nil, &retryableStatusError{code: resp.StatusCode, msg: fmt.Sprintf("mcp http %d from %s", resp.StatusCode, renderedURL)}
		}
		if isExplicitDefiniteRejection(op, resp.StatusCode) {
			return nil, fmt.Errorf("%w: %w: mcp http %d from %s", ErrDefiniteRejection, ErrNonRetryable, resp.StatusCode, renderedURL)
		}
		return nil, fmt.Errorf("%w: %w: mcp http %d from %s", ErrIndeterminateOutcome, ErrNonRetryable, resp.StatusCode, renderedURL)
	}

	rpcResp, parseErr := ParseMCPHTTPResponse(resp.Header.Get("Content-Type"), respBody, 1)
	if parseErr != nil {
		return nil, fmt.Errorf("%w: %w: %v", ErrIndeterminateOutcome, ErrNonRetryable, parseErr)
	}
	if rpcResp.Error != nil {
		return nil, fmt.Errorf("%w: %w: mcp error %d: %s", ErrIndeterminateOutcome, ErrNonRetryable, rpcResp.Error.Code, rpcResp.Error.Message)
	}
	if isErr, _ := rpcResp.Result["isError"].(bool); isErr {
		return nil, fmt.Errorf("%w: %w: mcp tool %q returned isError=true", ErrIndeterminateOutcome, ErrNonRetryable, toolName)
	}

	payload := extractMCPResultMap(rpcResp.Result)
	extracted := map[string]any{}
	if len(op.Extract) > 0 {
		for k, path := range op.Extract {
			if val, eErr := ExtractDotPath(payload, path); eErr == nil {
				extracted[k] = val
			}
		}
	} else {
		extracted = payload
	}
	rawExtracted, _ := json.Marshal(payload)
	return &ExecResult{
		Extracted:       extracted,
		StatusCode:      resp.StatusCode,
		RawBody:         rawExtracted,
		RedactedSummary: map[string]any{"phase": phase, "tool": toolName, "status_code": resp.StatusCode},
	}, nil
}

func (d *MCPDriver) ensureSession(ctx context.Context, serverURL string, headers map[string]string) mcpSessionState {
	d.mu.Lock()
	if st, ok := d.sessions[serverURL]; ok {
		d.mu.Unlock()
		return st
	}
	d.mu.Unlock()

	sid, proto, _ := DoMCPStreamableHandshake(ctx, d.client, serverURL, headers, "sagad-mcp-driver")
	st := mcpSessionState{id: sid, proto: proto}
	if sid != "" {
		d.mu.Lock()
		d.sessions[serverURL] = st
		d.mu.Unlock()
	}
	return st
}

func extractMCPResultMap(result map[string]any) map[string]any {
	if result == nil {
		return map[string]any{}
	}
	if sc, ok := result["structuredContent"].(map[string]any); ok {
		return sc
	}
	if content, ok := result["content"].([]any); ok && len(content) > 0 {
		if first, ok := content[0].(map[string]any); ok {
			if txt, ok := first["text"].(string); ok {
				var parsed map[string]any
				if err := json.Unmarshal([]byte(txt), &parsed); err == nil {
					return parsed
				}
				return map[string]any{"text": txt}
			}
		}
	}
	return result
}

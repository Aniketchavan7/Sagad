package runner

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"net/http"
	"strings"
)

// MCPRPCError models a JSON-RPC 2.0 error object from an MCP server.
type MCPRPCError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
	Data    any    `json:"data,omitempty"`
}

// MCPJSONRPCEnvelope represents one parsed JSON-RPC response message.
type MCPJSONRPCEnvelope struct {
	JSONRPC string         `json:"jsonrpc"`
	ID      any            `json:"id"`
	Method  string         `json:"method,omitempty"`
	Result  map[string]any `json:"result,omitempty"`
	Error   *MCPRPCError   `json:"error,omitempty"`
}

// ParseMCPHTTPResponse decodes an MCP Streamable HTTP response supporting both
// application/json and bounded text/event-stream SSE event streams.
func ParseMCPHTTPResponse(contentType string, body []byte, expectedID any) (*MCPJSONRPCEnvelope, error) {
	if len(body) > maxHTTPResponseBytes {
		return nil, fmt.Errorf("mcp response exceeded %d byte limit", maxHTTPResponseBytes)
	}
	mediaType, _, _ := mime.ParseMediaType(contentType)
	trimmed := bytes.TrimSpace(body)
	isSSE := strings.EqualFold(mediaType, "text/event-stream") ||
		((mediaType == "" || mediaType == "text/plain") && (bytes.HasPrefix(trimmed, []byte("event:")) || bytes.HasPrefix(trimmed, []byte("data:"))))

	if !isSSE {
		dec := json.NewDecoder(bytes.NewReader(trimmed))
		dec.UseNumber()
		var env MCPJSONRPCEnvelope
		if err := dec.Decode(&env); err != nil {
			return nil, fmt.Errorf("invalid mcp json response: %w", err)
		}
		return &env, nil
	}

	var matched *MCPJSONRPCEnvelope
	var firstResp *MCPJSONRPCEnvelope
	var dataLines []string

	flushEvent := func() error {
		if len(dataLines) == 0 {
			return nil
		}
		payload := strings.TrimSpace(strings.Join(dataLines, "\n"))
		dataLines = dataLines[:0]
		if payload == "" || payload == "[DONE]" {
			return nil
		}
		dec := json.NewDecoder(strings.NewReader(payload))
		dec.UseNumber()
		var env MCPJSONRPCEnvelope
		if err := dec.Decode(&env); err != nil {
			return fmt.Errorf("invalid mcp sse json event: %w", err)
		}
		// Skip server-to-client JSON-RPC notifications (no ID and has method).
		if env.ID == nil && env.Method != "" {
			return nil
		}
		if expectedID != nil && rpcIDsEqual(env.ID, expectedID) {
			matched = &env
			return nil
		}
		if firstResp == nil && (env.Result != nil || env.Error != nil || env.ID != nil) {
			firstResp = &env
		}
		return nil
	}

	scanner := bufio.NewScanner(bytes.NewReader(body))
	scanner.Buffer(make([]byte, 0, 64*1024), maxHTTPResponseBytes)
	for scanner.Scan() {
		line := strings.TrimSuffix(scanner.Text(), "\r")
		if line == "" {
			if err := flushEvent(); err != nil {
				return nil, err
			}
			if matched != nil {
				return matched, nil
			}
			continue
		}
		if strings.HasPrefix(line, ":") {
			continue
		}
		if strings.HasPrefix(line, "data:") {
			val := strings.TrimPrefix(line, "data:")
			val = strings.TrimPrefix(val, " ")
			dataLines = append(dataLines, val)
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("read mcp sse stream: %w", err)
	}
	if err := flushEvent(); err != nil {
		return nil, err
	}
	if matched != nil {
		return matched, nil
	}
	if expectedID == nil && firstResp != nil {
		return firstResp, nil
	}
	return nil, fmt.Errorf("mcp sse stream ended without matching JSON-RPC response")
}

func rpcIDsEqual(a, b any) bool {
	if a == nil || b == nil {
		return false
	}
	return fmt.Sprint(a) == fmt.Sprint(b)
}

// DoMCPStreamableHandshake performs the MCP Streamable HTTP initialize +
// notifications/initialized handshake, sending Accept: application/json, text/event-stream
// and returning any server-issued Mcp-Session-Id and negotiated protocolVersion.
func DoMCPStreamableHandshake(ctx context.Context, client *http.Client, serverURL string, extraHeaders map[string]string, clientName string) (sessionID, protocolVersion string, initOK bool) {
	if client == nil {
		client = http.DefaultClient
	}
	if clientName == "" {
		clientName = "sagad-mcp-client"
	}
	initBody, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      0,
		"method":  "initialize",
		"params": map[string]any{
			"protocolVersion": "2025-11-25",
			"capabilities":    map[string]any{},
			"clientInfo":      map[string]any{"name": clientName, "version": "0.3.2"},
		},
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, serverURL, bytes.NewReader(initBody))
	if err != nil {
		return "", "", false
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	for k, v := range extraHeaders {
		req.Header.Set(k, v)
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", "", false
	}
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
	_ = resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", "", false
	}
	negotiatedProto := "2025-11-25"
	if env, pErr := ParseMCPHTTPResponse(resp.Header.Get("Content-Type"), respBody, 0); pErr == nil && env != nil {
		if env.Error != nil {
			return "", "", false
		}
		if pv, ok := env.Result["protocolVersion"].(string); ok && strings.TrimSpace(pv) != "" {
			negotiatedProto = strings.TrimSpace(pv)
		}
	}

	sid := strings.TrimSpace(resp.Header.Get("Mcp-Session-Id"))

	// Send mandatory MCP notifications/initialized notification before tools/call.
	notifBody, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"method":  "notifications/initialized",
	})
	nReq, nErr := http.NewRequestWithContext(ctx, http.MethodPost, serverURL, bytes.NewReader(notifBody))
	if nErr == nil {
		nReq.Header.Set("Content-Type", "application/json")
		nReq.Header.Set("Accept", "application/json, text/event-stream")
		if sid != "" {
			nReq.Header.Set("Mcp-Session-Id", sid)
		}
		if negotiatedProto != "" {
			nReq.Header.Set("MCP-Protocol-Version", negotiatedProto)
		}
		for k, v := range extraHeaders {
			nReq.Header.Set(k, v)
		}
		if nResp, doErr := client.Do(nReq); doErr == nil {
			_, _ = io.Copy(io.Discard, io.LimitReader(nResp.Body, 16*1024))
			_ = nResp.Body.Close()
		}
	}
	return sid, negotiatedProto, true
}

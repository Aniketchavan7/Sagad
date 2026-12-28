package runner

import "testing"

func FuzzParseMCPSSE(f *testing.F) {
	f.Add("event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"ok\":true}}\n\n")
	f.Add(": keepalive\n\ndata: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/log\"}\n\ndata: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"isError\":false}}\n\n")
	f.Add("data: [DONE]\n\ndata: {broken json")
	f.Add("{\"jsonrpc\":\"2.0\",\"id\":1,\"error\":{\"code\":-32000,\"message\":\"fail\"}}")

	f.Fuzz(func(t *testing.T, payload string) {
		_, _ = ParseMCPHTTPResponse("text/event-stream", []byte(payload), 1)
		_, _ = ParseMCPHTTPResponse("application/json", []byte(payload), 1)
	})
}

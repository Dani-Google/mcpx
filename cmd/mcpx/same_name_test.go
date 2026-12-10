package main

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
)

// Names are not checked for uniqueness, and the policy of the last entry is
// the one in force. The backend must come from the same entry, whatever the
// transports, or calls run on one server under the policy of another.
func TestSameServerNameUsesLastEntry(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"from":"http"}}`))
	}))
	defer up.Close()
	httpYAML := "  - name: twin\n    transport: http\n    url: " + up.URL + "\n"
	stdioYAML := stdioServerYAML(t, "twin", "1", "")

	for _, tc := range []struct {
		name, servers string
		wantHTTP      bool
	}{
		{"stdio then http", stdioYAML + httpYAML, true},
		{"http then stdio", httpYAML + stdioYAML, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rl := startStdioGateway(t, filepath.Join(t.TempDir(), "mcpx.yaml"), stdioHeader+"servers:\n"+tc.servers)
			code, body := toolCall(rl.handler, "twin", "pid", nil)
			if code != http.StatusOK {
				t.Fatalf("status %d: %s", code, body)
			}
			if got := body == `{"jsonrpc":"2.0","id":1,"result":{"from":"http"}}`; got != tc.wantHTTP {
				t.Errorf("served by http = %v, want %v: %s", got, tc.wantHTTP, body)
			}
		})
	}
}

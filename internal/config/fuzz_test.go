package config

import (
	"os"
	"path/filepath"
	"testing"
)

// FuzzLoad feeds arbitrary bytes to the config loader. A bad file must give
// an error, never a panic. Spec URLs are not fetched. Run longer with:
//
//	go test ./internal/config -run '^$' -fuzz FuzzLoad -fuzztime 2m
func FuzzLoad(f *testing.F) {
	f.Add([]byte("listen: :8080\nservers:\n  - name: a\n    url: http://localhost:9000\n"))
	f.Add([]byte("servers: []\n"))
	f.Add([]byte("servers:\n  - name: a\n    command: echo\n"))
	f.Add([]byte("auth: {enabled: true, type: oauth}\n"))
	f.Add([]byte("\x00\xff: [\n"))
	f.Add([]byte("listen: :8080\n---\nauth: {enabled: true, type: none}\n"))
	f.Add([]byte("---\nlisten: :8080\n---\n# end\n"))
	dir := f.TempDir()
	path := filepath.Join(dir, "mcpx.yaml")
	f.Fuzz(func(t *testing.T, data []byte) {
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Skip()
		}
		cfg, err := LoadSkippingSpecURLs(path)
		if err == nil && cfg == nil {
			t.Fatalf("LoadSkippingSpecURLs returned no config and no error for %q", data)
		}
	})
}

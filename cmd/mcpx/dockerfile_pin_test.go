package main

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// Every base image in a Dockerfile must be pinned by digest, with the tag kept
// for readers: image:tag@sha256:<64 hex>. A tag alone can move (#112).
var pinnedFrom = regexp.MustCompile(`^(?i:FROM)\s+(--platform=\S+\s+)?[^\s@]+/?[^/:@\s]+:[^/@\s]+@sha256:[0-9a-f]{64}(\s+(?i:AS)\s+\S+)?$`)

func TestDockerfileBaseImagesPinnedByDigest(t *testing.T) {
	files, err := filepath.Glob(filepath.Join("..", "..", "Dockerfile*"))
	if err != nil || len(files) < 2 {
		t.Fatalf("expected Dockerfile and Dockerfile.release at the repo root, got %v (%v)", files, err)
	}
	for _, file := range files {
		name := filepath.Base(file)
		t.Run(name, func(t *testing.T) {
			data, err := os.ReadFile(file)
			if err != nil {
				t.Fatal(err)
			}
			froms := 0
			stages := map[string]bool{}
			for _, line := range strings.Split(string(data), "\n") {
				line = strings.TrimSpace(line)
				if len(line) < 5 || !strings.EqualFold(line[:5], "FROM ") {
					continue
				}
				fields := strings.Fields(line)
				var args []string // fields after FROM, minus flags
				for _, f := range fields[1:] {
					if !strings.HasPrefix(f, "--") {
						args = append(args, f)
					}
				}
				if len(args) == 0 {
					t.Errorf("unparsable FROM line: %q", line)
					continue
				}
				isStage := stages[strings.ToLower(args[0])] // FROM <earlier stage>
				if len(args) == 3 && strings.EqualFold(args[1], "AS") {
					stages[strings.ToLower(args[2])] = true
				}
				if isStage || strings.EqualFold(args[0], "scratch") {
					continue
				}
				froms++
				if !pinnedFrom.MatchString(line) {
					t.Errorf("base image not pinned as image:tag@sha256:<digest>: %q", line)
				}
			}
			if froms == 0 {
				t.Fatalf("no FROM line found in %s", name)
			}
		})
	}
}

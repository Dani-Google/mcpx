package scan

import (
	"bytes"
	"context"
	"io"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/rohitgollarahalli/mcpx/internal/config"
)

func failingFetch(t *testing.T, script string, verbose *bytes.Buffer) (string, time.Duration) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("needs a POSIX shell")
	}
	s := Server{Name: "x", Transport: "stdio", Command: "sh", Args: []string{"-c", script}}
	start := time.Now()
	var w io.Writer // stay a nil interface when not verbose
	if verbose != nil {
		w = verbose
	}
	_, err := fetch(context.Background(), s, 5*time.Second, "test", config.DefaultLimits(), w)
	took := time.Since(start)
	if err == nil {
		t.Fatal("expected failure")
	}
	return err.Error(), took
}

// One over-long line must not hide the lines after it (#150).
const floodScript = `head -c 1200000 /dev/zero | tr '\0' A >&2; echo >&2; echo "first after flood" >&2; echo "final error line" >&2; exit 3`

func TestStderrFloodKeepsFinalError(t *testing.T) {
	msg, _ := failingFetch(t, floodScript, nil)
	if !strings.Contains(msg, "(server said: ") || !strings.Contains(msg, "final error line") {
		t.Fatalf("tail lost the final line: %.300q", msg)
	}
	if len(msg) > 8192 {
		t.Fatalf("error message not bounded: %d bytes", len(msg))
	}
}

func TestStderrFloodKeepsFinalErrorVerbose(t *testing.T) {
	var out bytes.Buffer
	msg, _ := failingFetch(t, floodScript, &out)
	if !strings.Contains(msg, "final error line") {
		t.Fatalf("tail lost the final line: %.300q", msg)
	}
	if !strings.Contains(out.String(), "[x] first after flood\n") || !strings.Contains(out.String(), "[x] final error line\n") {
		t.Fatalf("-v output lost lines after the flood: %.300q", out.String())
	}
	if out.Len() > 3*4096+200 {
		t.Fatalf("-v output not bounded: %d bytes", out.Len())
	}
}

func TestStderrUnterminatedLastLine(t *testing.T) {
	msg, _ := failingFetch(t, `printf 'no newline at end' >&2; exit 1`, nil)
	if !strings.Contains(msg, "no newline at end") {
		t.Fatalf("got %q", msg)
	}
}

// A grandchild that inherits stderr must not make a failed start slow (#153).
func TestStderrHeldOpenByGrandchildIsFast(t *testing.T) {
	msg, took := failingFetch(t, `echo "boom before exit" >&2; (exec sleep 3 >/dev/null </dev/null) & exit 1`, nil)
	if !strings.Contains(msg, "boom before exit") {
		t.Fatalf("tail missing: %q", msg)
	}
	if took > time.Second {
		t.Fatalf("failed start took %v", took)
	}
	t.Logf("failed start with grandchild took %v", took)
}

func TestStderrNormalFailureUnchanged(t *testing.T) {
	msg, took := failingFetch(t, `echo one >&2; echo two >&2; exit 1`, nil)
	if !strings.Contains(msg, "(server said: one | two)") {
		t.Fatalf("got %q", msg)
	}
	if took > time.Second {
		t.Fatalf("took %v", took)
	}
}

//go:build !linux

package stdio

import (
	"os"
	"testing"
)

func killPid(pid int) {
	if p, err := os.FindProcess(pid); err == nil {
		_ = p.Kill()
	}
}

// assertGone is a no-op where the process group is not killed.
func assertGone(*testing.T, int) {}

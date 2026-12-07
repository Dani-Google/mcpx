//go:build !linux

package stdio

import "os/exec"

// reaper reaps one child process. Where waitid(WNOWAIT) is not available to make a group kill safe
// (macOS, the BSDs, Windows) it only ever kills the child itself; os.Process.Kill is safe
// against pid reuse, so no extra ordering is needed.
type reaper struct{ cmd *exec.Cmd }

func newReaper(cmd *exec.Cmd) *reaper { return &reaper{cmd: cmd} }

// setProcessGroup is a no-op where process groups are not available.
func setProcessGroup(*exec.Cmd) {}

// wait reaps the child; descendants are not tracked, so killOnExit is ignored.
func (r *reaper) wait(func() bool) error { return r.cmd.Wait() }

// killGroup kills only the child itself and reports whether it tried to.
func (r *reaper) killGroup() bool {
	if r.cmd.Process == nil {
		return false
	}
	return r.cmd.Process.Kill() == nil
}

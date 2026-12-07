//go:build linux

package stdio

import (
	"errors"
	"os/exec"
	"sync"
	"syscall"

	"golang.org/x/sys/unix"
)

// reaper owns reaping one child process and the group kill that must never
// follow it.
//
// A group kill, kill(-pgid), is only safe while the leader has not been reaped:
// a zombie leader still reserves its pid as the group id. Once Wait has reaped
// it and no member is left, the id is a free pid that may belong to an
// unrelated process group by now. So reaping and killing are serialized by mu,
// and the kill is skipped once reaped is set.
type reaper struct {
	cmd    *exec.Cmd
	mu     sync.Mutex
	reaped bool
}

func newReaper(cmd *exec.Cmd) *reaper { return &reaper{cmd: cmd} }

// setProcessGroup puts the child in its own process group so killGroup can
// reach its descendants too.
func setProcessGroup(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
}

// wait blocks until the child has exited and then reaps it. It first waits
// without reaping (waitid with WNOWAIT), so the child stays a zombie and its
// group id stays reserved, and kills the group's remaining members in that
// window, before reaping. Ordering matters: the zombie leader keeps its pid
// reserved as the group id, so no unrelated group can have reused it, and mu
// keeps Close's killGroup from interleaving with the reap. After cmd.Wait the
// pid is free and kill(-pgid) could hit an unrelated group, so it is never
// done after that. This covers a server that exits on its own as well as one
// that Close stopped. Without a successful waitid (it failed) nothing proves
// the leader is unreaped, so the kill is skipped.
func (r *reaper) wait() error {
	var info unix.Siginfo
	var werr error
	for {
		werr = unix.Waitid(unix.P_PID, r.cmd.Process.Pid, &info, unix.WEXITED|unix.WNOWAIT, nil)
		if !errors.Is(werr, syscall.EINTR) {
			break // on any other error Wait below reports it
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if werr == nil {
		r.killLocked()
	}
	err := r.cmd.Wait()
	r.reaped = true
	return err
}

// killGroup kills the child's whole process group, or just the child if that
// fails, unless the child has already been reaped. It reports whether a signal
// was sent.
func (r *reaper) killGroup() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.killLocked()
}

func (r *reaper) killLocked() bool {
	if r.reaped {
		return false
	}
	if syscall.Kill(-r.cmd.Process.Pid, syscall.SIGKILL) != nil {
		_ = r.cmd.Process.Kill()
	}
	return true
}

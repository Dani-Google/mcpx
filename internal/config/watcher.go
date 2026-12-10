package config

import (
	"context"
	"os"
	"time"
)

// ReloadFunc is invoked with a freshly loaded, validated config
// whenever the watched file changes. If it returns an error, the config
// was not applied: the watcher reports it through the caller's onError
// and tries the file again later, as it does after a load error.
type ReloadFunc func(*Config) error

const defaultWatchInterval = 2 * time.Second

// Watch polls the config file for modifications and calls onReload
// with a freshly validated Config each time the file changes on disk.
// A changed file is loaded only after its size and modification time
// have stayed the same for about one interval, so a reload follows a
// save by one to two intervals. A file that keeps changing more often
// than that is not loaded until it stops (SIGHUP still reloads it).
//
// Polling is used (instead of fsnotify) to preserve mcpx's zero-dependency
// promise. The default interval is 2 seconds when interval <= 0.
//
// Watch blocks until ctx is cancelled. Errors from loading or applying a
// config are reported via onError but do not stop the watcher — a broken
// config should not take down a running gateway. An error that repeats for the
// same file is reported once. Retries back off up to 5 minutes; a new edit is tried once it settles.
func Watch(ctx context.Context, path string, interval time.Duration, onReload ReloadFunc, onError func(error)) {
	if interval <= 0 {
		interval = defaultWatchInterval
	}

	poll := configPoller(path, interval, time.Now, Load, onReload, onError)
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			poll()
		}
	}
}

func configPoller(path string, interval time.Duration, now func() time.Time, load func(string) (*Config, error), onReload ReloadFunc, onError func(error)) func() {
	if interval <= 0 {
		interval = defaultWatchInterval
	}
	lastMod, lastSize := statSnapshot(path)
	// pendingMod/pendingSize hold a changed version seen on an earlier
	// poll, and pendingSince when it was first seen. A version is loaded
	// only once it has stayed unchanged for about one interval of wall
	// time (not just one more poll: after a slow load the ticker can fire
	// twice in quick succession), so a write that pauses for less than
	// that is not applied half done.
	var pendingMod, pendingSince time.Time
	var pendingSize int64 = -1
	settle := interval - interval/10 // allow for ticker jitter
	var failedMod time.Time
	var failedSize int64 = -1
	var failedReason string
	var nextRetry time.Time
	var delay time.Duration
	const maxDelay = 5 * time.Minute

	return func() {
		mod, size := statSnapshot(path)
		if mod.Equal(lastMod) && size == lastSize {
			failedSize = -1
			pendingSize = -1
			return
		}

		// A save that truncates before writing can be seen as an empty
		// file, which would parse as a valid config with no servers.
		// Wait for content instead of reloading it.
		if size == 0 {
			pendingSize = -1
			return
		}

		// Wait until the file has stopped changing for one interval. A
		// script or editor that writes in steps can leave a prefix on
		// disk that is valid YAML on its own (for example, everything
		// before the auth block), and loading it would briefly apply the
		// wrong config.
		if !mod.Equal(pendingMod) || size != pendingSize {
			pendingMod, pendingSize, pendingSince = mod, size, now()
			return
		}
		if now().Sub(pendingSince) < settle {
			return
		}

		sameFailure := mod.Equal(failedMod) && size == failedSize
		start := now()
		if sameFailure && start.Before(nextRetry) {
			return
		}
		cfg, err := load(path)
		// If the file changed while it was being read, the read may
		// have seen a partial write. The new version goes through the
		// settle wait above on a later poll.
		if mod2, size2 := statSnapshot(path); !mod2.Equal(mod) || size2 != size {
			return
		}
		// A config that loads but can't be applied is a failure like any
		// other: the running config is still the old one, so try again.
		if err == nil {
			err = onReload(cfg)
		}
		if err != nil {
			if sameFailure {
				delay = min(2*delay, maxDelay)
			} else {
				delay = min(interval, maxDelay)
			}
			if onError != nil && (!sameFailure || err.Error() != failedReason) {
				onError(err)
			}
			failedReason = err.Error()
			nextRetry = start.Add(delay)
			failedMod, failedSize = mod, size
			return
		}
		lastMod, lastSize = mod, size
		failedSize = -1
	}
}

// statSnapshot returns the file mtime and size, or zero values if the
// file is missing. Missing files are treated as "unchanged" so that a
// transient rename-during-write (common editor pattern) does not flap.
func statSnapshot(path string) (time.Time, int64) {
	fi, err := os.Stat(path)
	if err != nil {
		return time.Time{}, 0
	}
	return fi.ModTime(), fi.Size()
}

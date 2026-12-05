package config

import (
	"context"
	"os"
	"time"
)

// ReloadFunc is invoked with a freshly loaded, validated config
// whenever the watched file changes. If it returns an error, the
// watcher logs it (via the caller's onError) and keeps watching.
type ReloadFunc func(*Config) error

const defaultWatchInterval = 2 * time.Second

// Watch polls the config file for modifications and calls onReload
// with a freshly validated Config each time the file changes on disk.
//
// Polling is used (instead of fsnotify) to preserve mcpx's zero-dependency
// promise. The default interval is 2 seconds when interval <= 0.
//
// Watch blocks until ctx is cancelled. Load errors are reported via
// onError but do not stop the watcher — a broken config should not
// take down a running gateway.
// Retries back off up to 5 minutes; file edits retry on the next poll.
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
	var failedMod time.Time
	var failedSize int64 = -1
	var nextRetry time.Time
	var delay time.Duration
	const maxDelay = 5 * time.Minute

	return func() {
		mod, size := statSnapshot(path)
		if mod.Equal(lastMod) && size == lastSize {
			failedSize = -1
			return
		}

		// A save that truncates before writing can be seen as an empty
		// file, which would parse as a valid config with no servers.
		// Wait for content instead of reloading it.
		if size == 0 {
			return
		}

		sameFailure := mod.Equal(failedMod) && size == failedSize
		start := now()
		if sameFailure && start.Before(nextRetry) {
			return
		}
		cfg, err := load(path)
		// If the file changed while it was being read, the read may
		// have seen a partial write. Retry on the next tick.
		if mod2, size2 := statSnapshot(path); !mod2.Equal(mod) || size2 != size {
			return
		}
		if err != nil {
			if sameFailure {
				delay = min(2*delay, maxDelay)
			} else {
				delay = min(interval, maxDelay)
				if onError != nil {
					onError(err)
				}
			}
			nextRetry = start.Add(delay)
			failedMod, failedSize = mod, size
			return
		}
		lastMod, lastSize = mod, size
		failedSize = -1
		if err := onReload(cfg); err != nil {
			if onError != nil {
				onError(err)
			}
		}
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

package proxy

import "time"

// SetReplyFlushInterval sets the FlushInterval that gateways built from now
// on give their reverse proxies (0: no flush timer) and returns a func that
// puts the old value back. For tests that are not run in parallel.
func SetReplyFlushInterval(d time.Duration) (restore func()) {
	old := replyFlushInterval
	replyFlushInterval = d
	return func() { replyFlushInterval = old }
}

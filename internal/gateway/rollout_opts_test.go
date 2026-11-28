package gateway

import "time"

// drainOptions is the only place TestRolloutIsLossless touches the graceful
// shutdown options. Emptied, the same test runs against a gateway without them,
// where it fails.
func drainOptions(o *Options, delay, timeout time.Duration) {
	o.ShutdownDelay, o.ShutdownTimeout = delay, timeout
}

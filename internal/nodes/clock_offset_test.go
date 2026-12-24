package nodes

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"
	"time"
)

func TestClockWarningClearsOnAlignedHeartbeat(t *testing.T) {
	for _, offset := range []time.Duration{10 * time.Minute, -10 * time.Minute} {
		var logs bytes.Buffer
		r := &Registry{logger: slog.New(slog.NewTextHandler(&logs, nil))}
		h := new(LocalHealth)
		r.WatchClock(h)
		r.checkClock(t.Context(), HeartbeatInterval)
		if h.ClockStep.Load() {
			t.Error("normal heartbeat delay reported as clock skew")
		}
		r.checkClock(t.Context(), offset)
		r.checkClock(t.Context(), offset)
		if !h.ClockStep.Load() || strings.Count(logs.String(), "Check time synchronisation") != 1 {
			t.Errorf("missing or repeated alarm: %s", logs.String())
		}
		r.checkClock(t.Context(), 0)
		r.checkClock(t.Context(), 0)
		if h.ClockStep.Load() || strings.Count(logs.String(), "clocks agree again") != 1 {
			t.Errorf("recovery: %s", logs.String())
		}
	}
}

package nodes

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"
	"time"
)

func TestClockStepInEitherDirectionSurvivesCorrection(t *testing.T) {
	now := time.Now()
	for _, step := range []time.Duration{-time.Hour, time.Hour} {
		var out bytes.Buffer
		h := new(LocalHealth)
		r := &Registry{logger: slog.New(slog.NewTextHandler(&out, nil))}
		r.WatchClock(h)
		r.checkElapsed(t.Context(), now, now.Add(time.Hour), time.Hour)
		r.checkClock(t.Context(), HeartbeatInterval)
		if h.ClockStep.Load() {
			t.Fatal("delayed heartbeat interpreted as clock step")
		}
		r.checkElapsed(t.Context(), now, now.Add(HeartbeatInterval+step), HeartbeatInterval)
		if !h.ClockStep.Load() {
			t.Errorf("missed step %s", step)
		}
		r.checkElapsed(t.Context(), now, now.Add(HeartbeatInterval-step), HeartbeatInterval)
		if !h.ClockStep.Load() || strings.Count(out.String(), "Clock change detected") != 1 {
			t.Fatal(out.String())
		}
		h = new(LocalHealth)
		r.WatchClock(h)
		r.checkClock(t.Context(), step)
		if !h.ClockStep.Load() {
			t.Errorf("missed database offset %s", step)
		}
	}
}

package pkgcatalogue_test

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/obs"
)

// A round ends by finding no further Mac. That happens on every tick of an
// idle server, so it must not be logged as a failed transaction (#4598).
func TestDefinitionRolloutWithNoTargetIsNotAFailure(t *testing.T) {
	t.Parallel()
	f := newRolloutFixture(t)
	var logs bytes.Buffer
	if err := f.rollout.Tick(obs.WithLogger(f.ctx, slog.New(slog.NewJSONHandler(&logs, nil)))); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(logs.String(), string(obs.EventTransactionFailed)) {
		t.Fatalf("an empty round was logged as a failed transaction: %s", logs.String())
	}
}

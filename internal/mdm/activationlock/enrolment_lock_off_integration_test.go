package activationlock_test

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/obs"
)

// The search runs every few seconds and the setting ships off, so finding it
// off must not be logged as a failed transaction (#4598).
func TestEnrolmentLockSearchWithTheSettingOffIsNotAFailure(t *testing.T) {
	f := newEnrolmentLock(t)
	var logs bytes.Buffer
	ctx := obs.WithLogger(t.Context(), slog.New(slog.NewJSONHandler(&logs, nil)))
	search := func(step string) {
		if err := f.service.LockWaitingEnrolments(ctx); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(logs.String(), string(obs.EventTransactionFailed)) {
			t.Fatalf("%s was logged as a failed transaction: %s", step, logs.String())
		}
	}
	search("setting never saved")
	f.setting(t, "mdm.ade.activationLock", "false")
	search("setting off")
	f.require(t, "setting off", "", 0)
}

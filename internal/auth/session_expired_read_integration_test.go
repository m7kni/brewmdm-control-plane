package auth

import (
	"errors"
	"strings"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/obs"
)

// An expired or revoked session presented to the gate is an expected refusal,
// not a store failure: it must not log store.transaction.failed at error level,
// and must still report its own closed cause and the unchanged public outcome.
func TestExpiredSessionReadIsARefusalNotATransactionFailure(t *testing.T) {
	t.Parallel()
	harness := startAuthSchema(t)
	store := NewStore(harness.ApplicationPool())
	for _, tc := range []struct {
		name   string
		update string
	}{
		{"idle expired", `UPDATE sessions SET idle_expires_at = clock_timestamp() - interval '1 minute' WHERE id = $1`},
		{"absolute expired", `UPDATE sessions SET idle_expires_at = clock_timestamp() - interval '1 minute', absolute_expires_at = clock_timestamp() - interval '1 minute' WHERE id = $1`},
		{"revoked", `UPDATE sessions SET revoked_at = clock_timestamp() WHERE id = $1`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, read := captureSessionCauses(t)
			credentials, sessionID, _, _, _, _ := seedBrowserSession(ctx, t, harness)
			if _, err := harness.ApplicationPool().Exec(ctx, tc.update, sessionID); err != nil {
				t.Fatal(err)
			}
			_, err := store.AuthorizeSession(ctx, credentials.SessionToken, credentials.CSRFToken, GeneralSession)
			if !errors.Is(err, ErrSessionUnavailable) {
				t.Fatalf("AuthorizeSession() error = %v, want ErrSessionUnavailable", err)
			}
			causes, raw := read()
			if cause := onlySessionCause(t, causes); cause != obs.CauseSessionNotFound {
				t.Errorf("cause = %q, want %q", cause, obs.CauseSessionNotFound)
			}
			if strings.Contains(raw, "store.transaction.failed") {
				t.Errorf("an expected session refusal was logged as a store transaction failure: %s", raw)
			}
		})
	}
}

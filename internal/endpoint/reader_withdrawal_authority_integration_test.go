package endpoint_test

import (
	"net/http"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
)

// The database can record an Admin withdrawal, but the server still requires
// an Owner. Exercise both callers against the same live reader confirmation.
func TestReaderWithdrawalRefusesAdmin(t *testing.T) {
	t.Parallel()
	exerciseReaderPair(t, func(t *testing.T, f *preauthorizedEnrollmentFixture, claim, occurrence string) {
		admin, _ := seedFirstOIDCHTTPActor(t, f, "admin")
		actor := auth.Session{UserID: admin.userID.String(), ID: admin.sessionID.String(), Scope: auth.GeneralSession}
		body := `{"withdrawOccurrence":"` + occurrence + `"}`
		key := uuid.NewString()
		readerDecision(t, f, actor, claim, key, body, http.StatusForbidden)
		var intact bool
		if err := f.harness.ApplicationPool().QueryRow(t.Context(), `SELECT reader_withdrawn_at IS NULL AND reader_withdrawal_owner_user_id IS NULL
 FROM device_enrollment_approvals WHERE claim_id=$1 AND reader_occurrence_id=$2`, claim, occurrence).Scan(&intact); err != nil || !intact {
			t.Fatalf("reader confirmation after Admin refusal: intact=%t, err=%v", intact, err)
		}
		readerDecision(t, f, f.session, claim, key, body, http.StatusOK)
	}, "")
}

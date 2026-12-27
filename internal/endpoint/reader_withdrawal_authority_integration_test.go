package endpoint_test

import (
	"net/http"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
)

// Exercise the same live reader confirmation before and after an Admin grant.
func TestReaderWithdrawalRequiresAdministrativeAssignment(t *testing.T) {
	t.Parallel()
	exerciseReaderPair(t, func(t *testing.T, f *preauthorizedEnrollmentFixture, claim, occurrence string) {
		person, _ := seedFirstOIDCHTTPActor(t, f, "operator")
		actor := auth.Session{UserID: person.userID.String(), ID: person.sessionID.String(), Scope: auth.GeneralSession}
		body := `{"withdrawOccurrence":"` + occurrence + `"}`
		key := uuid.NewString()
		readerDecision(t, f, actor, claim, key, body, http.StatusForbidden)
		var intact bool
		if err := f.harness.ApplicationPool().QueryRow(t.Context(), `SELECT reader_withdrawn_at IS NULL AND reader_withdrawal_owner_user_id IS NULL
 FROM device_enrollment_approvals WHERE claim_id=$1 AND reader_occurrence_id=$2`, claim, occurrence).Scan(&intact); err != nil || !intact {
			t.Fatalf("reader confirmation after Operator refusal: intact=%t, err=%v", intact, err)
		}
		pool := f.harness.ApplicationPool()
		if _, err := pool.Exec(t.Context(), `INSERT INTO access_assignments(user_id,role,limited) VALUES($1,'admin',false)`, person.userID); err != nil {
			t.Fatal(err)
		}
		readerDecision(t, f, actor, claim, key, body, http.StatusOK)
		var attributed bool
		if err := pool.QueryRow(t.Context(), `SELECT reader_withdrawn_at IS NOT NULL AND reader_withdrawal_owner_user_id=$3 AND reader_withdrawal_session_id=$4
 FROM device_enrollment_approvals WHERE claim_id=$1 AND reader_occurrence_id=$2`, claim, occurrence, person.userID, person.sessionID).Scan(&attributed); err != nil || !attributed {
			t.Fatalf("Admin withdrawal: attributed=%t, err=%v", attributed, err)
		}
	}, "")
}

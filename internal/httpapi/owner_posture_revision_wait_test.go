package httpapi

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/posture"
)

// A pre-wait revision comparison would accept revision 1. The real route must
// wait for the competing group writer and compare against its committed 2.
func TestPostureCohortExpectedRevisionIsCheckedAfterGroupLockWait(t *testing.T) {
	t.Parallel()
	f := newFleetApplyFixture(t)
	limits, err := adminapi.PostureLimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	service, err := posture.NewService(f.h.ApplicationPool(), limits)
	if err != nil {
		t.Fatal(err)
	}
	f.router = f.composeWith(false, func(config *RouterConfig) {
		config.Posture = &PostureRoutesConfig{Sessions: ownerWaveTwoSessionsStub{session: f.owner}, Service: service, ExpectedOrigin: ownerEnrollmentTestOrigin}
	})
	group := f.consoleGroup("Servers")
	// Commit the new revision first so its actor FK does not hold a user lock
	// ahead of the request's authority locks. Only the group update stays open.
	if _, err := f.h.ApplicationPool().Exec(f.ctx, `INSERT INTO device_group_revisions(group_id,revision,name_snapshot,membership_digest,created_by_user_id,created_at,previous_revision) SELECT id,2,name,sha256('second'),created_by_user_id,clock_timestamp(),1 FROM device_groups WHERE id=$1::uuid`, group); err != nil {
		t.Fatal(err)
	}
	tx, err := f.h.ApplicationPool().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(f.ctx) }()
	var pid int
	if err := tx.QueryRow(f.ctx, `SELECT pg_backend_pid() FROM device_groups WHERE id=$1::uuid FOR UPDATE`, group).Scan(&pid); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(f.ctx, `UPDATE device_groups SET current_revision=2 WHERE id=$1::uuid`, group); err != nil {
		t.Fatal(err)
	}
	raw := fmt.Sprintf(`{"groupId":%q,"groupRevision":1,"policyId":"macos","ruleId":"firewall","expiresAt":%q}`, group, time.Now().UTC().Add(time.Hour).Truncate(time.Second).Format(postureExpiryLayout))
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		done <- updateLatestServe(f.router, updateLatestRequest(http.MethodPost, "/api/v1/posture/cohort-exceptions", raw, true))
	}()
	timer := time.NewTimer(10 * time.Second)
	defer timer.Stop()
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	waiting := false
	for !waiting {
		select {
		case response := <-done:
			t.Fatalf("grant returned before group writer released: %d %s", response.Code, response.Body.String())
		case <-timer.C:
			t.Fatal("grant never waited on the group lock")
		case <-ticker.C:
			if err := f.h.AdminPool().QueryRow(f.ctx, `SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE $1=ANY(pg_blocking_pids(pid)) AND query LIKE '%FROM device_groups grp%FOR NO KEY UPDATE%')`, pid).Scan(&waiting); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := tx.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	select {
	case response := <-done:
		var failure map[string]json.RawMessage
		if response.Code != http.StatusConflict || json.Unmarshal(response.Body.Bytes(), &failure) != nil || string(failure["error"]) != `"invalid-state"` {
			t.Fatalf("post-wait stale revision: %d %s", response.Code, response.Body.String())
		}
	case <-timer.C:
		t.Fatal("grant did not finish after group writer committed")
	}
	var grants, audits int
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT (SELECT count(*) FROM posture_cohort_exceptions WHERE group_id=$1::uuid),(SELECT count(*) FROM audit_events WHERE event_type='posture.exception.granted' AND subject_id=$1::uuid)`, group).Scan(&grants, &audits); err != nil || grants != 0 || audits != 0 {
		t.Fatalf("stale grant wrote grants=%d audits=%d err=%v", grants, audits, err)
	}
}

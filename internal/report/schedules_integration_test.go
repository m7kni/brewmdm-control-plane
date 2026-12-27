package report

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	reportlimits "github.com/m7kni/brewmdm-protocol/go/report"
)

type fixedEmailAvailability struct {
	available bool
	reason    string
}

func (availability fixedEmailAvailability) ReportEmailAvailability(context.Context) (bool, string) {
	return availability.available, availability.reason
}

func TestScheduleServiceCRUDUsesDatabaseTimeAndStrictConcurrency(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := startReportScheduleSchema(t)
	userID, sessionID, emailIdentityID := seedScheduleAuthority(ctx, t, harness)
	limits := scheduleTestLimits()
	service, err := NewScheduleService(harness.ApplicationPool(), limits, fixedEmailAvailability{available: true})
	if err != nil {
		t.Fatal(err)
	}

	created, err := service.Create(ctx, userID.String(), sessionID.String(), "create-key", ScheduleInput{
		Types:                     []Type{SoftwareInventory, CompliancePosture},
		WindowSeconds:             limits.DefaultWindowSeconds,
		CadenceSeconds:            limits.DefaultScheduleCadenceSeconds,
		RecipientEmailIdentityIDs: []string{emailIdentityID.String()},
	})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if created.CreatedAt.IsZero() || !created.CreatedAt.Equal(created.UpdatedAt) {
		t.Fatalf("created timestamps = %s / %s", created.CreatedAt, created.UpdatedAt)
	}
	wantDueDelta, ok := checkedSecondsDuration(limits.DefaultScheduleCadenceSeconds)
	if !ok {
		t.Fatal("default cadence does not fit time.Duration")
	}
	if got := created.NextDueAt.Sub(created.CreatedAt); got != wantDueDelta {
		t.Fatalf("next due delta = %s", got)
	}
	if len(created.Types) != 2 || created.Types[0] != CompliancePosture || created.Types[1] != SoftwareInventory {
		t.Fatalf("canonical types = %#v", created.Types)
	}
	if created.AttachCSV {
		t.Fatal("default AttachCSV = true, want false")
	}

	replayed, err := service.Create(ctx, userID.String(), sessionID.String(), "create-key", ScheduleInput{
		Types:                     []Type{CompliancePosture, SoftwareInventory},
		WindowSeconds:             limits.DefaultWindowSeconds,
		CadenceSeconds:            limits.DefaultScheduleCadenceSeconds,
		RecipientEmailIdentityIDs: []string{emailIdentityID.String()},
	})
	if err != nil || replayed.ID != created.ID {
		t.Fatalf("Create replay = %#v, %v", replayed, err)
	}

	updated, err := service.Update(ctx, userID.String(), sessionID.String(), "update-key", created.ID, ScheduleInput{
		Types:                     []Type{OperationOutcomes},
		WindowSeconds:             limits.DefaultWindowSeconds,
		CadenceSeconds:            limits.DefaultScheduleCadenceSeconds,
		RecipientEmailIdentityIDs: []string{emailIdentityID.String()},
		ExpectedUpdatedAt:         created.UpdatedAt.Format(time.RFC3339Nano),
	})
	if err != nil {
		t.Fatalf("Update: %v", err)
	}
	if !updated.UpdatedAt.After(created.UpdatedAt) || len(updated.Types) != 1 || updated.Types[0] != OperationOutcomes {
		t.Fatalf("updated schedule = %#v", updated)
	}
	_, err = service.Update(ctx, userID.String(), sessionID.String(), "stale-update-key", created.ID, ScheduleInput{
		Types:                     []Type{OperationOutcomes},
		WindowSeconds:             limits.DefaultWindowSeconds,
		CadenceSeconds:            limits.DefaultScheduleCadenceSeconds,
		RecipientEmailIdentityIDs: []string{emailIdentityID.String()},
		ExpectedUpdatedAt:         created.UpdatedAt.Format(time.RFC3339Nano),
	})
	if !errors.Is(err, ErrConflict) {
		t.Fatalf("stale Update error = %v", err)
	}

	listed, err := service.List(ctx, userID.String(), sessionID.String(), ScheduleListInput{})
	if err != nil || !listed.Available || len(listed.Items) != 1 || listed.Items[0].ID != created.ID {
		t.Fatalf("List = %#v, %v", listed, err)
	}
	if err := service.Delete(ctx, userID.String(), sessionID.String(), "delete-key", created.ID); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	listed, err = service.List(ctx, userID.String(), sessionID.String(), ScheduleListInput{})
	if err != nil || len(listed.Items) != 0 {
		t.Fatalf("List after delete = %#v, %v", listed, err)
	}
}

func TestScheduleServiceReportsEmailUnavailableWithReason(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := startReportScheduleSchema(t)
	userID, sessionID, _ := seedScheduleAuthority(ctx, t, harness)
	service, err := NewScheduleService(harness.ApplicationPool(), scheduleTestLimits(), fixedEmailAvailability{reason: "Transactional email is disabled by instance configuration."})
	if err != nil {
		t.Fatal(err)
	}

	listed, err := service.List(ctx, userID.String(), sessionID.String(), ScheduleListInput{})
	if err != nil || listed.Available || listed.Reason == "" || len(listed.Items) != 0 {
		t.Fatalf("List = %#v, %v", listed, err)
	}
}

func TestScheduleServiceListFiltersAndPagesWithAQueryBoundCursor(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := startReportScheduleSchema(t)
	userID, sessionID, emailIdentityID := seedScheduleAuthority(ctx, t, harness)
	service, err := NewScheduleService(harness.ApplicationPool(), scheduleTestLimits(), fixedEmailAvailability{available: true})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, time.August, 8, 12, 0, 0, 0, time.UTC)
	for index := uint64(0); index <= testScheduleAdminLimits().PageItems; index++ {
		id := uuid.New()
		at := now.Add(time.Duration(index) * time.Second)
		if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO report_schedules(id,created_by_user_id,cadence_seconds,window_seconds,next_due_at,created_at,updated_at) VALUES($1,$2,$3,$4,$5,$5,$5)`, id, userID, int64(scheduleTestLimits().DefaultScheduleCadenceSeconds), int64(scheduleTestLimits().DefaultWindowSeconds), at); err != nil { // #nosec G115 -- ReportMetadata validates both generated limits below MaxInt64.
			t.Fatal(err)
		}
		if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO report_schedule_types(schedule_id,report_type) VALUES($1,$2)`, id, SoftwareInventory); err != nil {
			t.Fatal(err)
		}
		if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO report_schedule_recipients(schedule_id,email_identity_id) VALUES($1,$2)`, id, emailIdentityID); err != nil {
			t.Fatal(err)
		}
	}
	first, err := service.List(ctx, userID.String(), sessionID.String(), ScheduleListInput{Type: SoftwareInventory})
	if err != nil || len(first.Items) != int(testScheduleAdminLimits().PageItems) || first.NextCursor == nil { // #nosec G115 -- fixture uses validated admin limits.
		t.Fatalf("first List = %#v, %v", first, err)
	}
	second, err := service.List(ctx, userID.String(), sessionID.String(), ScheduleListInput{Type: SoftwareInventory, Cursor: *first.NextCursor})
	if err != nil || len(second.Items) != 1 || second.NextCursor != nil {
		t.Fatalf("second List = %#v, %v", second, err)
	}
	if first.Items[0].ID == second.Items[0].ID {
		t.Fatal("cursor page repeated the first schedule")
	}
	filtered, err := service.List(ctx, userID.String(), sessionID.String(), ScheduleListInput{Search: second.Items[0].ID})
	if err != nil || len(filtered.Items) != 1 || filtered.Items[0].ID != second.Items[0].ID {
		t.Fatalf("filtered List = %#v, %v", filtered, err)
	}
}

func TestScheduleServiceListUsesOneAuthorizedRepeatableReadSnapshot(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	harness := startReportScheduleSchema(t)
	userID, sessionID, emailIdentityID := seedScheduleAuthority(ctx, t, harness)
	service, err := NewScheduleService(harness.ApplicationPool(), scheduleTestLimits(), fixedEmailAvailability{available: true})
	if err != nil {
		t.Fatal(err)
	}

	scheduleID := uuid.New()
	createdAt := time.Date(2026, time.August, 8, 12, 0, 0, 0, time.UTC)
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO report_schedules(id,created_by_user_id,cadence_seconds,window_seconds,next_due_at,created_at,updated_at) VALUES($1,$2,$3,$4,$5,$6,$6)`, scheduleID, userID, int64(scheduleTestLimits().DefaultScheduleCadenceSeconds), int64(scheduleTestLimits().DefaultWindowSeconds), createdAt.Add(time.Hour), createdAt); err != nil { // #nosec G115 -- ReportMetadata validates both generated limits below MaxInt64.
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO report_schedule_types(schedule_id,report_type) VALUES($1,$2)`, scheduleID, SoftwareInventory); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO report_schedule_recipients(schedule_id,email_identity_id) VALUES($1,$2)`, scheduleID, emailIdentityID); err != nil {
		t.Fatal(err)
	}

	const barrierKey int64 = 23082301
	barrierSchema := fmt.Sprintf(`
ALTER TABLE report_schedules RENAME TO report_schedules_snapshot_base;
CREATE FUNCTION report_schedule_list_snapshot_barrier() RETURNS boolean
LANGUAGE plpgsql VOLATILE AS $function$
BEGIN
    PERFORM pg_advisory_xact_lock(%d);
    RETURN true;
END
$function$;
CREATE VIEW report_schedules AS
SELECT base.*
FROM report_schedules_snapshot_base base
WHERE report_schedule_list_snapshot_barrier();
GRANT SELECT ON report_schedules TO brewmdm_app;`, barrierKey)
	if _, err := harness.MigrationPool().Exec(ctx, barrierSchema); err != nil {
		t.Fatalf("install list snapshot barrier: %v", err)
	}

	blocker, err := harness.ApplicationPool().Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer blocker.Release()
	if _, err := blocker.Exec(ctx, `SELECT pg_advisory_lock($1)`, barrierKey); err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = blocker.Exec(context.Background(), `SELECT pg_advisory_unlock($1)`, barrierKey) }()

	type listResult struct {
		value ScheduleList
		err   error
	}
	result := make(chan listResult, 1)
	go func() {
		value, err := service.List(ctx, userID.String(), sessionID.String(), ScheduleListInput{})
		result <- listResult{value: value, err: err}
	}()
	waitForReportScheduleListBarrier(ctx, t, harness)

	mutation, err := harness.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := mutation.Exec(ctx, `DELETE FROM report_schedule_types WHERE schedule_id=$1`, scheduleID); err != nil {
		_ = mutation.Rollback(ctx)
		t.Fatal(err)
	}
	if _, err := mutation.Exec(ctx, `INSERT INTO report_schedule_types(schedule_id,report_type) VALUES($1,$2)`, scheduleID, OperationOutcomes); err != nil {
		_ = mutation.Rollback(ctx)
		t.Fatal(err)
	}
	if _, err := mutation.Exec(ctx, `UPDATE sessions SET revoked_at=clock_timestamp() WHERE id=$1`, sessionID); err != nil {
		_ = mutation.Rollback(ctx)
		t.Fatal(err)
	}
	if err := mutation.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := blocker.Exec(ctx, `SELECT pg_advisory_unlock($1)`, barrierKey); err != nil {
		t.Fatal(err)
	}

	listed := <-result
	if listed.err != nil {
		t.Fatalf("List: %v", listed.err)
	}
	if len(listed.value.Items) != 1 || listed.value.Items[0].ID != scheduleID.String() {
		t.Fatalf("List items = %#v", listed.value.Items)
	}
	if got := listed.value.Items[0].Types; len(got) != 1 || got[0] != SoftwareInventory {
		t.Fatalf("List types = %#v, want the pre-mutation authorized snapshot", got)
	}
	if _, err := service.List(ctx, userID.String(), sessionID.String(), ScheduleListInput{}); !errors.Is(err, ErrForbidden) {
		t.Fatalf("List after committed session revocation = %v, want forbidden", err)
	}
}

func waitForReportScheduleListBarrier(ctx context.Context, t *testing.T, harness *testdb.Harness) {
	t.Helper()
	for {
		var waiting bool
		if err := harness.AdminPool().QueryRow(ctx, `SELECT EXISTS (
SELECT 1
FROM pg_stat_activity
WHERE datname = current_database() AND usename='brewmdm_app'
  AND wait_event_type='Lock'
  AND lower(wait_event) LIKE '%%advisory%%'
  AND query LIKE '%%FROM report_schedules schedule%%'
)`).Scan(&waiting); err != nil {
			t.Fatalf("observe list snapshot barrier: %v", err)
		}
		if waiting {
			return
		}
		select {
		case <-ctx.Done():
			t.Fatalf("wait for list snapshot barrier: %v", ctx.Err())
		case <-time.After(10 * time.Millisecond):
		}
	}
}

func TestValidScheduleInputIsActionAwareAndUnitSafe(t *testing.T) {
	limits := scheduleTestLimits()
	identity := uuid.NewString()
	valid := ScheduleInput{Types: []Type{CompliancePosture}, WindowSeconds: limits.DefaultWindowSeconds, CadenceSeconds: limits.DefaultScheduleCadenceSeconds, RecipientEmailIdentityIDs: []string{identity}}
	if !validScheduleInput(valid, limits, "create") {
		t.Fatal("valid create rejected")
	}
	withExpected := valid
	withExpected.ExpectedUpdatedAt = "2026-08-07T12:00:00Z"
	if validScheduleInput(withExpected, limits, "create") || !validScheduleInput(withExpected, limits, "update") {
		t.Fatal("create/update expectedUpdatedAt contract not enforced")
	}
	withExpected.ExpectedUpdatedAt = "2026-08-07T12:00:00+00:00"
	if validScheduleInput(withExpected, limits, "update") {
		t.Fatal("non-canonical UTC timestamp accepted")
	}
	duplicate := valid
	duplicate.RecipientEmailIdentityIDs = []string{identity, identity}
	if validScheduleInput(duplicate, limits, "create") {
		t.Fatal("duplicate recipient accepted")
	}
	if !validScheduleInput(ScheduleInput{}, limits, "delete") || validScheduleInput(valid, limits, "delete") || validScheduleInput(ScheduleInput{AttachCSV: true}, limits, "delete") {
		t.Fatal("delete input contract not enforced")
	}
}

func TestScheduleServicePersistsAndUpdatesAttachCSV(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := startReportScheduleSchema(t)
	userID, sessionID, emailIdentityID := seedScheduleAuthority(ctx, t, harness)
	limits := scheduleTestLimits()
	service, err := NewScheduleService(harness.ApplicationPool(), limits, fixedEmailAvailability{available: true})
	if err != nil {
		t.Fatal(err)
	}

	input := ScheduleInput{
		Types:                     []Type{CompliancePosture},
		WindowSeconds:             limits.DefaultWindowSeconds,
		CadenceSeconds:            limits.DefaultScheduleCadenceSeconds,
		AttachCSV:                 true,
		RecipientEmailIdentityIDs: []string{emailIdentityID.String()},
	}
	created, err := service.Create(ctx, userID.String(), sessionID.String(), "attach-create-key", input)
	if err != nil {
		t.Fatalf("Create with AttachCSV: %v", err)
	}
	if !created.AttachCSV {
		t.Fatal("created.AttachCSV = false, want true")
	}
	replayed, err := service.Create(ctx, userID.String(), sessionID.String(), "attach-create-key", input)
	if err != nil || !replayed.AttachCSV {
		t.Fatalf("Create replay = %#v, %v", replayed, err)
	}
	conflictInput := input
	conflictInput.AttachCSV = false
	if _, err := service.Create(ctx, userID.String(), sessionID.String(), "attach-create-key", conflictInput); !errors.Is(err, ErrConflict) {
		t.Fatalf("Create replay with changed AttachCSV = %v, want ErrConflict", err)
	}

	listed, err := service.List(ctx, userID.String(), sessionID.String(), ScheduleListInput{})
	if err != nil || len(listed.Items) != 1 || !listed.Items[0].AttachCSV {
		t.Fatalf("List after create = %#v, %v", listed, err)
	}

	updated, err := service.Update(ctx, userID.String(), sessionID.String(), "attach-disable-key", created.ID, ScheduleInput{
		Types:                     []Type{CompliancePosture},
		WindowSeconds:             limits.DefaultWindowSeconds,
		CadenceSeconds:            limits.DefaultScheduleCadenceSeconds,
		AttachCSV:                 false,
		RecipientEmailIdentityIDs: []string{emailIdentityID.String()},
		ExpectedUpdatedAt:         created.UpdatedAt.Format(time.RFC3339Nano),
	})
	if err != nil {
		t.Fatalf("Update to disable AttachCSV: %v", err)
	}
	if updated.AttachCSV {
		t.Fatal("updated.AttachCSV = true, want false")
	}
	listed, err = service.List(ctx, userID.String(), sessionID.String(), ScheduleListInput{})
	if err != nil || len(listed.Items) != 1 || listed.Items[0].AttachCSV {
		t.Fatalf("List after disable = %#v, %v", listed, err)
	}

	reEnabled, err := service.Update(ctx, userID.String(), sessionID.String(), "attach-enable-key", created.ID, ScheduleInput{
		Types:                     []Type{CompliancePosture},
		WindowSeconds:             limits.DefaultWindowSeconds,
		CadenceSeconds:            limits.DefaultScheduleCadenceSeconds,
		AttachCSV:                 true,
		RecipientEmailIdentityIDs: []string{emailIdentityID.String()},
		ExpectedUpdatedAt:         updated.UpdatedAt.Format(time.RFC3339Nano),
	})
	if err != nil {
		t.Fatalf("Update to re-enable AttachCSV: %v", err)
	}
	if !reEnabled.AttachCSV {
		t.Fatal("reEnabled.AttachCSV = false, want true")
	}
}

func scheduleTestLimits() Limits {
	return Limits{
		MaximumWindowSeconds:          reportlimits.ReportV1MaximumWindowSeconds,
		DefaultWindowSeconds:          reportlimits.ReportV1DefaultWindowSeconds,
		MaximumRowsPerReport:          reportlimits.ReportV1MaximumRowsPerReport,
		MaximumExportBytes:            reportlimits.ReportV1MaximumExportBytes,
		ScheduleCadenceMinimumSeconds: reportlimits.ReportV1ScheduleCadenceMinimumSeconds,
		DefaultScheduleCadenceSeconds: reportlimits.ReportV1DefaultScheduleCadenceSeconds,
		MaximumRecipientsPerSchedule:  reportlimits.ReportV1MaximumRecipientsPerSchedule,
	}
}

func seedScheduleAuthority(ctx context.Context, t *testing.T, harness *testdb.Harness) (uuid.UUID, uuid.UUID, uuid.UUID) {
	t.Helper()
	userID, sessionID, emailIdentityID := uuid.New(), uuid.New(), uuid.New()
	now := time.Now().UTC()
	if _, err := harness.ApplicationPool().Exec(ctx, `WITH person AS (INSERT INTO users(id,state,created_at) VALUES ($1,'active',$2) RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,'owner',false FROM person`, userID, now); err != nil {
		t.Fatal(err)
	}
	tokenDigest := sha256.Sum256([]byte("schedule-token-" + sessionID.String()))
	csrfDigest := sha256.Sum256([]byte("schedule-csrf-" + sessionID.String()))
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO sessions(id,user_id,scope,token_digest,csrf_digest,fresh_at,created_at,last_seen_at,idle_expires_at,absolute_expires_at) VALUES($1,$2,'general',$3,$4,$5,$5,$5,$6,$7)`, sessionID, userID, tokenDigest[:], csrfDigest[:], now, now.Add(time.Hour), now.Add(2*time.Hour)); err != nil {
		t.Fatal(err)
	}
	// The schedule recipient is a verified OIDC contact, the only kind a
	// schedule may select (#1667).
	seedOIDCContact(ctx, t, harness, userID, emailIdentityID, "verified", make([]byte, 12), []byte("encrypted"), make([]byte, 16))
	testdb.SignIn(ctx, t, harness.ApplicationPool(), sessionID)
	return userID, sessionID, emailIdentityID
}

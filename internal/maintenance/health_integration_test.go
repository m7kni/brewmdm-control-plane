package maintenance

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"log/slog"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/retention"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

// The seeded past of the retired invitation job, an overdue cursor and a run
// without a receipt, is not projected and does not fail the read.
func TestHealthServiceProjectsAllDomainsFromOnePostgresSnapshot(t *testing.T) {
	t.Parallel()
	harness := startMaintenanceSchema(t)
	ctx := context.Background()
	userID, sessionID := seedMaintenanceHealthSession(ctx, t, harness)
	fixture := seedMaintenanceHealthProjection(ctx, t, harness)

	view, err := NewHealthService(harness.ApplicationPool()).Read(ctx, userID.String(), sessionID.String())
	if err != nil {
		t.Fatalf("Read() error = %v", err)
	}
	if got := maintenanceHealthDomains(view); !reflect.DeepEqual(got, []string{"external_device_metadata", "quota", "retention", "transient"}) {
		t.Fatalf("domain order = %v, want external_device_metadata, quota, retention, transient", got)
	}

	externalMetadata := view.Domains[0]
	if externalMetadata.ReceiptState != "absent" || externalMetadata.CursorState != "uninitialized" || externalMetadata.LeaseState != "none" || externalMetadata.DueState != "not-configured" || externalMetadata.LastErrorClass != "none" || externalMetadata.LastErrorAt != nil || externalMetadata.BacklogState != "unknown" || externalMetadata.LastCompletedAt != nil {
		t.Fatalf("external metadata projection = %#v", externalMetadata)
	}
	quota := view.Domains[1]
	if quota.ReceiptState != "recorded" || quota.CursorState != "run-attached" || quota.LeaseState != "expired" || quota.DueState != "due" || quota.LastErrorClass != "task-failed" || quota.LastErrorAt == nil || quota.BacklogState != "not-indicated" || !sameHealthTime(quota.LastCompletedAt, fixture.quotaCompletedAt) {
		t.Fatalf("quota projection = %#v", quota)
	}
	retention := view.Domains[2]
	if retention.ReceiptState != "recorded" || retention.CursorState != "scheduled" || retention.LeaseState != "none" || retention.DueState != "overdue" || retention.LastErrorClass != "none" || retention.LastErrorAt != nil || retention.BacklogState != "not-indicated" || !sameHealthTime(retention.LastCompletedAt, fixture.retentionCompletedAt) {
		t.Fatalf("retention projection = %#v", retention)
	}
	transient := view.Domains[3]
	if transient.ReceiptState != "recorded" || transient.CursorState != "uninitialized" || transient.LeaseState != "none" || transient.DueState != "unknown" || transient.LastErrorClass != "none" || transient.LastErrorAt != nil || transient.BacklogState != "not-indicated" || !sameHealthTime(transient.LastCompletedAt, fixture.transientCompletedAt) {
		t.Fatalf("transient projection = %#v", transient)
	}
}

func TestHealthServiceFailsClosedForInvalidReceiptsAndDatabaseErrors(t *testing.T) {
	t.Parallel()
	for _, candidate := range []struct {
		name   string
		check  string
		mutate func(context.Context, *testing.T, *testdb.Harness, maintenanceHealthFixture)
	}{
		{
			name:  "missing exact retention child receipt",
			check: "retention-receipt-count",
			mutate: func(ctx context.Context, t *testing.T, harness *testdb.Harness, fixture maintenanceHealthFixture) {
				t.Helper()
				if _, err := harness.AdminPool().Exec(ctx, `DELETE FROM retention_maintenance_receipts WHERE run_id = $1`, uuid.NewSHA1(fixture.retentionRunID, []byte(retention.Operations))); err != nil {
					t.Fatalf("delete exact retention receipt: %v", err)
				}
			},
		},
		{
			name:  "mismatched retention receipt authority",
			check: "retention-receipt-authority-revision",
			mutate: func(ctx context.Context, t *testing.T, harness *testdb.Harness, fixture maintenanceHealthFixture) {
				t.Helper()
				if _, err := harness.AdminPool().Exec(ctx, `UPDATE retention_maintenance_receipts SET policy_authority_revision = policy_authority_revision + 1 WHERE run_id = $1`, uuid.NewSHA1(fixture.retentionRunID, []byte(retention.OperationDeliveryAttempts))); err != nil {
					t.Fatalf("mismatch retention receipt authority: %v", err)
				}
			},
		},
		{
			name:  "mismatched transient receipt class",
			check: "transient-receipt-class",
			mutate: func(ctx context.Context, t *testing.T, harness *testdb.Harness, fixture maintenanceHealthFixture) {
				t.Helper()
				if _, err := harness.AdminPool().Exec(ctx, `UPDATE retention_maintenance_receipts SET retention_class = 'raw-inventory-evidence' WHERE run_id = $1`, fixture.transientRunID); err != nil {
					t.Fatalf("mismatch transient receipt class: %v", err)
				}
			},
		},
		{
			name:  "receipt query permission denied",
			check: "quota-receipt-query",
			mutate: func(ctx context.Context, t *testing.T, harness *testdb.Harness, _ maintenanceHealthFixture) {
				t.Helper()
				if _, err := harness.AdminPool().Exec(ctx, `REVOKE SELECT ON quota_maintenance_receipts FROM brewmdm_app`); err != nil {
					t.Fatalf("revoke quota receipt read: %v", err)
				}
			},
		},
	} {
		t.Run(candidate.name, func(t *testing.T) {
			harness := startMaintenanceSchema(t)
			ctx := context.Background()
			userID, sessionID := seedMaintenanceHealthSession(ctx, t, harness)
			fixture := seedMaintenanceHealthProjection(ctx, t, harness)
			candidate.mutate(ctx, t, harness, fixture)

			logs := &bytes.Buffer{}
			service := NewHealthServiceWithLogger(harness.ApplicationPool(), slog.New(slog.NewJSONHandler(logs, nil)))
			view, err := service.Read(ctx, userID.String(), sessionID.String())
			if !errors.Is(err, ErrUnavailable) {
				t.Fatalf("Read() error = %v, want ErrUnavailable", err)
			}
			if !reflect.DeepEqual(view, HealthView{}) {
				t.Fatalf("Read() leaked partial view after failure: %#v", view)
			}
			if !strings.Contains(logs.String(), `"maintenance.check":"`+candidate.check+`"`) {
				t.Fatalf("validation log = %s, want check %q", logs.String(), candidate.check)
			}
			if candidate.check == "quota-receipt-query" && (!strings.Contains(logs.String(), `"db.sqlstate":"42501"`) || strings.Contains(logs.String(), "quota_maintenance_receipts") || strings.Contains(logs.String(), `"error":`)) {
				t.Fatalf("want only the SQLSTATE for the database error, got %s", logs)
			}
		})
	}
}

func TestHealthServiceAcceptsRetentionReceiptWithClassSpecificAuthority(t *testing.T) {
	t.Parallel()
	harness := startMaintenanceSchema(t)
	ctx := context.Background()
	userID, sessionID := seedMaintenanceHealthSession(ctx, t, harness)
	fixture := seedMaintenanceHealthProjection(ctx, t, harness)
	stageAuthority := []byte{0xdc, 0x97, 0x7c, 0x89, 0xb7, 0xb7, 0xb7, 0xd6, 0xf8, 0x49, 0xb9, 0x02, 0xbc, 0x9c, 0x57, 0x05, 0xb4, 0x55, 0xf6, 0x8b, 0x3e, 0xb1, 0x0a, 0xec, 0x32, 0xe5, 0xd1, 0x1f, 0xda, 0x83, 0x10, 0x4f}
	if _, err := harness.AdminPool().Exec(ctx, `UPDATE retention_maintenance_receipts SET policy_authority_fingerprint = $2 WHERE run_id = $1`, uuid.NewSHA1(fixture.retentionRunID, []byte(retention.Operations)), stageAuthority); err != nil {
		t.Fatalf("seed class-specific retention authority: %v", err)
	}
	logs := &bytes.Buffer{}
	service := NewHealthServiceWithLogger(harness.ApplicationPool(), slog.New(slog.NewJSONHandler(logs, nil)))

	view, err := service.Read(ctx, userID.String(), sessionID.String())
	if err != nil {
		t.Fatalf("Read() error = %v, want successful class-specific retention receipt", err)
	}
	if retentionDomain := view.Domains[2]; retentionDomain.ReceiptState != "recorded" || retentionDomain.BacklogState != "not-indicated" {
		t.Fatalf("retention projection = %#v", retentionDomain)
	}
	if !strings.Contains(logs.String(), `"maintenance.check":"retention-receipt-authority-fingerprint"`) || !strings.Contains(logs.String(), `"actual":"dc977c89b7b7b7d6f849b902bc9c5705b455f68b3eb10aec32e5d11fda83104f"`) {
		t.Fatalf("class-specific authority log = %s", logs.String())
	}
}

// Retention receipts count no status reports, so a run that left expired ones
// behind still shows work to do.
func TestHealthServiceShowsBacklogWhileStatusReportsAreExpired(t *testing.T) {
	harness := startMaintenanceSchema(t)
	ctx := context.Background()
	userID, sessionID := seedMaintenanceHealthSession(ctx, t, harness)
	seedMaintenanceHealthProjection(ctx, t, harness)
	if _, err := harness.AdminPool().Exec(ctx, `UPDATE retention_maintenance_receipts SET affected_count=0`); err != nil {
		t.Fatal(err)
	}
	service := NewHealthService(harness.ApplicationPool())
	backlog := func() string {
		t.Helper()
		view, err := service.Read(ctx, userID.String(), sessionID.String())
		if err != nil {
			t.Fatalf("Read() error = %v", err)
		}
		return view.Domains[2].BacklogState
	}
	if state := backlog(); state != "not-indicated" {
		t.Fatalf("backlog with nothing removed or left = %q", state)
	}
	// More reports than one sweep page holds that are old but kept, each the latest
	// full report of its device, then one older partial report that nothing names.
	// All are seeded without their other parents.
	seed := func(statements ...string) {
		t.Helper()
		tx, err := harness.AdminPool().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(context.Background()) }()
		for _, statement := range append([]string{`SET LOCAL session_replication_role = replica`}, statements...) {
			if _, err := tx.Exec(ctx, statement); err != nil {
				t.Fatalf("seed status report: %v", err)
			}
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
	}
	seed(
		`INSERT INTO mdm_devices (device_channel_id, operating_system, os_version, platform, model_family, authentication_generation) SELECT 'health-status-'||n,'macOS','26.0','macos','Mac',gen_random_uuid() FROM generate_series(0,201) n`,
		`INSERT INTO mdm_enrolments (id, normalised_id, device_channel_id, enrolment_type, topic, push_magic, token_hex, enabled, token_update_tally, supervised) SELECT md5('health-status-'||n)::uuid,'health-status-'||n,'health-status-'||n,'device','com.example.test','push-magic','aa',true,1,true FROM generate_series(0,201) n`,
		`INSERT INTO mdm_declaration_status_reports (id,enrolment_id,report,report_digest,authentication_generation,received_at) SELECT gen_random_uuid(),md5(device_channel_id)::uuid,'{"FullReport":true}',sha256('kept'::bytea),authentication_generation,clock_timestamp()-interval '399 days' FROM mdm_devices WHERE device_channel_id LIKE 'health-status-%' AND device_channel_id<>'health-status-0'`,
	)
	if state := backlog(); state != "not-indicated" {
		t.Fatalf("backlog with only kept status reports = %q", state)
	}
	seed(`INSERT INTO mdm_declaration_status_reports (id,enrolment_id,report,report_digest,received_at) VALUES (gen_random_uuid(),md5('health-status-0')::uuid,'{"Name":"old"}',sha256('old'::bytea),clock_timestamp()-interval '400 days')`)
	if state := backlog(); state != "possible" {
		t.Fatalf("backlog with an expired status report behind kept ones = %q", state)
	}
}

func TestHealthServiceProjectsOneActiveLeaseForConcurrentSchedulers(t *testing.T) {
	t.Parallel()
	harness := startMaintenanceSchema(t)
	ctx := context.Background()
	userID, sessionID := seedMaintenanceHealthSession(ctx, t, harness)
	task := newLeaseProbeTask(harness.ApplicationPool(), DomainQuota)
	schedules := []Schedule{{Domain: DomainQuota, Cadence: time.Hour, BatchSize: 1}}
	first, err := NewScheduler(harness.ApplicationPool(), time.Minute, schedules, []Task{task})
	if err != nil {
		t.Fatalf("first NewScheduler() error = %v", err)
	}
	second, err := NewScheduler(harness.ApplicationPool(), time.Minute, schedules, []Task{task})
	if err != nil {
		t.Fatalf("second NewScheduler() error = %v", err)
	}
	firstResult := make(chan struct {
		ran bool
		err error
	}, 1)
	go func() {
		ran, err := first.RunOnce(ctx)
		firstResult <- struct {
			ran bool
			err error
		}{ran: ran, err: err}
	}()
	<-task.firstStarted

	secondRan, secondErr := second.RunOnce(ctx)
	if secondErr != nil || secondRan {
		t.Fatalf("second scheduler ownership = ran=%t err=%v", secondRan, secondErr)
	}
	view, err := NewHealthService(harness.ApplicationPool()).Read(ctx, userID.String(), sessionID.String())
	if err != nil {
		t.Fatalf("Read() during active lease: %v", err)
	}
	quota := view.Domains[1]
	if quota.Domain != string(DomainQuota) || quota.ReceiptState != "absent" || quota.CursorState != "run-attached" || quota.LeaseState != "active" || quota.DueState != "due" || quota.LastCompletedAt != nil || quota.LastErrorClass != "none" || quota.LastErrorAt != nil || quota.BacklogState != "unknown" {
		t.Fatalf("active quota lease projection = %#v", quota)
	}
	if task.count() != 1 {
		t.Fatalf("scheduler executions = %d, want 1", task.count())
	}
	close(task.releaseFirst)
	result := <-firstResult
	if !result.ran || result.err != nil {
		t.Fatalf("first scheduler result = ran=%t err=%v", result.ran, result.err)
	}
}

func TestHealthServicePreservesLastFailureAfterTheExactRunIsRetried(t *testing.T) {
	t.Parallel()
	harness := startMaintenanceSchema(t)
	ctx := context.Background()
	userID, sessionID := seedMaintenanceHealthSession(ctx, t, harness)
	task := &healthQuotaReceiptTask{pool: harness.ApplicationPool(), failures: 1}
	scheduler, err := NewScheduler(harness.ApplicationPool(), time.Minute,
		[]Schedule{{Domain: DomainQuota, Cadence: time.Hour, BatchSize: 1}}, []Task{task})
	if err != nil {
		t.Fatalf("NewScheduler() error = %v", err)
	}

	if ran, runErr := scheduler.RunOnce(ctx); !ran || !errors.Is(runErr, errHealthQuotaTaskFailed) {
		t.Fatalf("failing RunOnce() = ran=%t err=%v", ran, runErr)
	}
	failedView, err := NewHealthService(harness.ApplicationPool()).Read(ctx, userID.String(), sessionID.String())
	if err != nil {
		t.Fatalf("Read() after task failure: %v", err)
	}
	failedQuota := failedView.Domains[1]
	if failedQuota.ReceiptState != "absent" || failedQuota.CursorState != "run-attached" || failedQuota.LeaseState != "none" || failedQuota.DueState != "due" || failedQuota.LastErrorClass != "task-failed" || failedQuota.LastErrorAt == nil || failedQuota.LastCompletedAt != nil || failedQuota.BacklogState != "unknown" {
		t.Fatalf("failed quota projection = %#v", failedQuota)
	}

	if ran, runErr := scheduler.RunOnce(ctx); !ran || runErr != nil {
		t.Fatalf("retried RunOnce() = ran=%t err=%v", ran, runErr)
	}
	retriedView, err := NewHealthService(harness.ApplicationPool()).Read(ctx, userID.String(), sessionID.String())
	if err != nil {
		t.Fatalf("Read() after exact retry: %v", err)
	}
	retriedQuota := retriedView.Domains[1]
	if retriedQuota.ReceiptState != "recorded" || retriedQuota.CursorState != "scheduled" || retriedQuota.LeaseState != "none" || retriedQuota.DueState != "scheduled" || retriedQuota.LastErrorClass != "task-failed" || retriedQuota.LastErrorAt == nil || retriedQuota.LastCompletedAt == nil || retriedQuota.BacklogState != "not-indicated" {
		t.Fatalf("retried quota projection = %#v", retriedQuota)
	}
	if len(task.runIDs) != 2 || task.runIDs[0] != task.runIDs[1] {
		t.Fatalf("retried run IDs = %v, want one exact run", task.runIDs)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE maintenance_domain_cursors
SET next_due_at = clock_timestamp() - interval '1 second', overdue_at = clock_timestamp() + interval '1 hour'
WHERE domain = 'quota'`); err != nil {
		t.Fatalf("make later quota run due: %v", err)
	}
	if ran, runErr := scheduler.RunOnce(ctx); !ran || runErr != nil {
		t.Fatalf("later clean RunOnce() = ran=%t err=%v", ran, runErr)
	}
	laterView, err := NewHealthService(harness.ApplicationPool()).Read(ctx, userID.String(), sessionID.String())
	if err != nil {
		t.Fatalf("Read() after later clean run: %v", err)
	}
	laterQuota := laterView.Domains[1]
	if laterQuota.LastErrorClass != "task-failed" || laterQuota.LastErrorAt == nil || laterQuota.ReceiptState != "recorded" {
		t.Fatalf("later clean quota projection = %#v", laterQuota)
	}
	if len(task.runIDs) != 3 || task.runIDs[2] == task.runIDs[1] {
		t.Fatalf("later run IDs = %v, want a fresh third run", task.runIDs)
	}
}

func TestHealthServiceClassifiesStorageFailureAndPreservesItAfterExactRetry(t *testing.T) {
	t.Parallel()
	harness := startMaintenanceSchema(t)
	ctx := context.Background()
	userID, sessionID := seedMaintenanceHealthSession(ctx, t, harness)
	task := &healthQuotaReceiptTask{pool: harness.ApplicationPool(), failures: 1, failure: ErrUnavailable}
	scheduler, err := NewScheduler(harness.ApplicationPool(), time.Minute,
		[]Schedule{{Domain: DomainQuota, Cadence: time.Hour, BatchSize: 1}}, []Task{task})
	if err != nil {
		t.Fatalf("NewScheduler() error = %v", err)
	}

	if ran, runErr := scheduler.RunOnce(ctx); !ran || !errors.Is(runErr, ErrUnavailable) {
		t.Fatalf("storage-failing RunOnce() = ran=%t err=%v", ran, runErr)
	}
	failedView, err := NewHealthService(harness.ApplicationPool()).Read(ctx, userID.String(), sessionID.String())
	if err != nil {
		t.Fatalf("Read() after storage failure: %v", err)
	}
	failedQuota := failedView.Domains[1]
	if failedQuota.ReceiptState != "absent" || failedQuota.CursorState != "run-attached" || failedQuota.LeaseState != "none" || failedQuota.LastErrorClass != "storage-unavailable" || failedQuota.LastErrorAt == nil || failedQuota.BacklogState != "unknown" {
		t.Fatalf("storage-failed quota projection = %#v", failedQuota)
	}

	if ran, runErr := scheduler.RunOnce(ctx); !ran || runErr != nil {
		t.Fatalf("storage retry RunOnce() = ran=%t err=%v", ran, runErr)
	}
	retriedView, err := NewHealthService(harness.ApplicationPool()).Read(ctx, userID.String(), sessionID.String())
	if err != nil {
		t.Fatalf("Read() after storage retry: %v", err)
	}
	retriedQuota := retriedView.Domains[1]
	if retriedQuota.ReceiptState != "recorded" || retriedQuota.CursorState != "scheduled" || retriedQuota.LeaseState != "none" || retriedQuota.LastErrorClass != "storage-unavailable" || retriedQuota.LastErrorAt == nil || retriedQuota.LastCompletedAt == nil || retriedQuota.BacklogState != "not-indicated" {
		t.Fatalf("storage-retried quota projection = %#v", retriedQuota)
	}
	if len(task.runIDs) != 2 || task.runIDs[0] != task.runIDs[1] {
		t.Fatalf("storage retry run IDs = %v, want one exact run", task.runIDs)
	}
}

func TestHealthServiceProjectsTransientCleanupThroughItsReceipt(t *testing.T) {
	t.Parallel()
	harness := startMaintenanceSchema(t)
	ctx := context.Background()
	userID, sessionID := seedMaintenanceHealthSession(ctx, t, harness)
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO device_authority_admission (
		key_digest, key_kind, failures, window_started_at, expires_at
	) VALUES ($1, 'pre-resolution', 1, clock_timestamp() - interval '3 days', clock_timestamp() - interval '2 days')`, bytes.Repeat([]byte{81}, 32)); err != nil {
		t.Fatalf("seed expired admission: %v", err)
	}

	service := retention.NewService(harness.ApplicationPool(), maintenanceRetentionAppender{})
	task := RetentionTask{
		TaskDomain: DomainTransient,
		Service:    service,
		Class:      retention.TransientAuthDeviceState,
		Policy:     transientRetentionPolicy(ProtocolRuntimeSettings().TransientBatchSize),
	}
	scheduler, err := NewScheduler(harness.ApplicationPool(), time.Minute,
		[]Schedule{{Domain: DomainTransient, Cadence: time.Hour, BatchSize: 1}}, []Task{task})
	if err != nil {
		t.Fatalf("NewScheduler() error = %v", err)
	}
	if ran, runErr := scheduler.RunOnce(ctx); !ran || runErr != nil {
		t.Fatalf("transient RunOnce() = ran=%t err=%v", ran, runErr)
	}

	view, err := NewHealthService(harness.ApplicationPool()).Read(ctx, userID.String(), sessionID.String())
	if err != nil {
		t.Fatalf("Read() after transient cleanup: %v", err)
	}
	transient := view.Domains[3]
	if transient.ReceiptState != "recorded" || transient.CursorState != "scheduled" || transient.LeaseState != "none" || transient.DueState != "scheduled" || transient.LastErrorClass != "none" || transient.LastErrorAt != nil || transient.LastCompletedAt == nil || transient.BacklogState != "not-indicated" {
		t.Fatalf("transient cleanup projection = %#v", transient)
	}
	var admissions int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM device_authority_admission`).Scan(&admissions); err != nil {
		t.Fatalf("read transient cleanup absence: %v", err)
	}
	if admissions != 0 {
		t.Fatalf("transient cleanup admissions=%d, want physical absence", admissions)
	}
}

func TestHealthServiceForbidsUnavailableAuthorityWithoutLeakingRows(t *testing.T) {
	t.Parallel()
	harness := startMaintenanceSchema(t)
	ctx := context.Background()
	_, sessionID := seedMaintenanceHealthSession(ctx, t, harness)
	seedMaintenanceHealthProjection(ctx, t, harness)

	view, err := NewHealthService(harness.ApplicationPool()).Read(ctx, uuid.NewString(), sessionID.String())
	if !errors.Is(err, ErrHealthForbidden) {
		t.Fatalf("Read() error = %v, want ErrHealthForbidden", err)
	}
	if !reflect.DeepEqual(view, HealthView{}) {
		t.Fatalf("forbidden Read() leaked view: %#v", view)
	}
}

type maintenanceHealthFixture struct {
	invitationCompletedAt time.Time
	quotaCompletedAt      time.Time
	retentionCompletedAt  time.Time
	transientCompletedAt  time.Time
	retentionRunID        uuid.UUID
	transientRunID        uuid.UUID
}

var errHealthQuotaTaskFailed = errors.New("health quota task failed")

type healthQuotaReceiptTask struct {
	pool     *pgxpool.Pool
	failures int
	failure  error
	runIDs   []string
}

func (task *healthQuotaReceiptTask) Domain() Domain { return DomainQuota }

func (task *healthQuotaReceiptTask) Run(ctx context.Context, runID string, _ int) error {
	task.runIDs = append(task.runIDs, runID)
	if task.failures > 0 {
		task.failures--
		if task.failure != nil {
			return task.failure
		}
		return errHealthQuotaTaskFailed
	}
	_, err := task.pool.Exec(ctx, `INSERT INTO quota_maintenance_receipts (run_id, maintenance_class, affected_count, completed_at)
VALUES ($1, 'resolved-identity-pruning', 0, clock_timestamp())`, runID)
	return err
}

func seedMaintenanceHealthSession(ctx context.Context, t *testing.T, harness *testdb.Harness) (uuid.UUID, uuid.UUID) {
	t.Helper()
	userID, sessionID := uuid.New(), uuid.New()
	if _, err := harness.ApplicationPool().Exec(ctx, `WITH person AS (INSERT INTO users(id,state) VALUES ($1,'active') RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,'admin',false FROM person`, userID); err != nil {
		t.Fatalf("seed health user: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO sessions (id, user_id, scope, token_digest, csrf_digest, fresh_at, created_at, last_seen_at, idle_expires_at, absolute_expires_at)
VALUES ($1, $2, 'general', $3, $4, clock_timestamp(), clock_timestamp(), clock_timestamp(), clock_timestamp() + interval '1 hour', clock_timestamp() + interval '2 hours')`, sessionID, userID, bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32)); err != nil {
		t.Fatalf("seed health session: %v", err)
	}
	testdb.SignIn(ctx, t, harness.ApplicationPool(), sessionID)
	return userID, sessionID
}

func seedMaintenanceHealthProjection(ctx context.Context, t *testing.T, harness *testdb.Harness) maintenanceHealthFixture {
	t.Helper()
	// PostgreSQL timestamps round-trip at microsecond precision. Normalize the
	// fixture before persisting it so the read-back assertion remains exact on
	// platforms whose time.Now implementation exposes nanoseconds.
	now := time.Now().UTC().Truncate(time.Microsecond)
	fixture := maintenanceHealthFixture{
		invitationCompletedAt: now.Add(-3 * time.Minute),
		quotaCompletedAt:      now.Add(-2 * time.Minute),
		retentionCompletedAt:  now.Add(-4 * time.Minute),
		transientCompletedAt:  now.Add(-time.Minute),
		retentionRunID:        uuid.New(),
		transientRunID:        uuid.New(),
	}
	pool := harness.ApplicationPool()
	invitationRunID, quotaCompletedRunID, quotaFailedRunID := uuid.New(), uuid.New(), uuid.New()
	if _, err := pool.Exec(ctx, `INSERT INTO maintenance_domain_runs (run_id, domain, scheduled_at, completed_at) VALUES
($1, 'invitation', clock_timestamp() - interval '4 minutes', $2),
($3, 'quota', clock_timestamp() - interval '3 minutes', $4),
($5, 'quota', clock_timestamp() - interval '1 minute', NULL)`, invitationRunID, fixture.invitationCompletedAt, quotaCompletedRunID, fixture.quotaCompletedAt, quotaFailedRunID); err != nil {
		t.Fatalf("seed invitation and quota runs: %v", err)
	}
	if _, err := pool.Exec(ctx, `UPDATE maintenance_domain_runs SET last_failure_class = 'task-failed', last_failed_at = clock_timestamp() - interval '30 seconds' WHERE run_id = $1`, quotaFailedRunID); err != nil {
		t.Fatalf("seed failed quota run: %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO maintenance_domain_runs (
run_id, domain, scheduled_at, completed_at, retention_policy_revision,
retention_raw_evidence_days, retention_history_days, retention_cadence_seconds,
retention_batch_size, retention_policy_fingerprint
) VALUES ($1, 'retention', clock_timestamp() - interval '5 minutes', $2, 7, $3, $4, 60, 1, $5)`, fixture.retentionRunID,
		fixture.retentionCompletedAt, ProtocolRetentionConfiguration().RawEvidenceDays, ProtocolRetentionConfiguration().CompactedHistoryDays,
		healthRuntimePolicyFingerprint(7, ProtocolRetentionConfiguration().RawEvidenceDays, ProtocolRetentionConfiguration().CompactedHistoryDays, 60, 1)); err != nil {
		t.Fatalf("seed retention run: %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO maintenance_domain_runs (run_id, domain, scheduled_at, completed_at)
VALUES ($1, 'transient', clock_timestamp() - interval '2 minutes', $2)`, fixture.transientRunID, fixture.transientCompletedAt); err != nil {
		t.Fatalf("seed transient run: %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO maintenance_domain_cursors (domain, next_due_at, overdue_at, run_id, lease_owner, lease_expires_at) VALUES
('invitation', clock_timestamp() - interval '2 hours', clock_timestamp() - interval '1 hour', NULL, NULL, NULL),
('quota', clock_timestamp() - interval '1 minute', clock_timestamp() + interval '1 minute', $1, $2, clock_timestamp() - interval '1 second'),
('retention', clock_timestamp() - interval '2 hours', clock_timestamp() - interval '1 hour', NULL, NULL, NULL)`, quotaFailedRunID, uuid.New()); err != nil {
		t.Fatalf("seed health cursors: %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO quota_maintenance_receipts (run_id, maintenance_class, affected_count, completed_at) VALUES ($1, 'resolved-identity-pruning', 0, $2)`, quotaCompletedRunID, fixture.quotaCompletedAt); err != nil {
		t.Fatalf("seed quota receipt: %v", err)
	}
	configuration := ProtocolRetentionConfiguration()
	classes, err := RetentionClasses(configuration)
	if err != nil {
		t.Fatalf("RetentionClasses(): %v", err)
	}
	for index, class := range classes {
		affected := int64(0)
		if index == 0 {
			affected = 1
		}
		if _, err := pool.Exec(ctx, `INSERT INTO retention_maintenance_receipts (
run_id, retention_class, policy_authority_revision, policy_authority_fingerprint,
cutoff_at, affected_count, completed_at
		) VALUES ($1, $2, 7, $3, clock_timestamp() - interval '1 day', $4, $5)`, uuid.NewSHA1(fixture.retentionRunID, []byte(class)), string(class), healthRuntimePolicyFingerprint(7, configuration.RawEvidenceDays, configuration.CompactedHistoryDays, 60, 1), affected, fixture.retentionCompletedAt); err != nil {
			t.Fatalf("seed retention receipt for %q: %v", class, err)
		}
	}
	if _, err := pool.Exec(ctx, `INSERT INTO retention_maintenance_receipts (
run_id, retention_class, policy_authority_revision, policy_authority_fingerprint,
cutoff_at, affected_count, completed_at
) VALUES ($1, 'transient-auth-device-state', 0, $2, clock_timestamp() - interval '1 day', 0, $3)`, fixture.transientRunID, healthStaticPolicyFingerprint(retention.TransientAuthDeviceState, transientRetentionPolicy(ProtocolRuntimeSettings().TransientBatchSize)), fixture.transientCompletedAt); err != nil {
		t.Fatalf("seed transient receipt: %v", err)
	}
	return fixture
}

func healthRuntimePolicyFingerprint(revision, rawDays, historyDays, cadenceSeconds, batchSize uint64) []byte {
	material := append([]byte("brewmdm.retention-runtime-policy-authority/v1\x00"), make([]byte, 40)...)
	binary.BigEndian.PutUint64(material[len(material)-40:len(material)-32], revision)
	binary.BigEndian.PutUint64(material[len(material)-32:len(material)-24], rawDays)
	binary.BigEndian.PutUint64(material[len(material)-24:len(material)-16], historyDays)
	binary.BigEndian.PutUint64(material[len(material)-16:len(material)-8], cadenceSeconds)
	binary.BigEndian.PutUint64(material[len(material)-8:], batchSize)
	digest := sha256.Sum256(material)
	return digest[:]
}

func healthStaticPolicyFingerprint(class retention.Class, policy retention.Policy) []byte {
	window, _ := policy.Window(class)
	batchSize, _ := policy.BatchSize(class)
	material := append([]byte("brewmdm.retention-static-policy-authority/v1\x00"), []byte(class)...)
	material = append(material, 0)
	values := make([]byte, 16)
	binary.BigEndian.PutUint64(values[:8], uint64(window))    // #nosec G115 -- production policy returned a positive protocol-bounded duration.
	binary.BigEndian.PutUint64(values[8:], uint64(batchSize)) // #nosec G115 -- production policy returned a positive protocol-bounded batch.
	material = append(material, values...)
	digest := sha256.Sum256(material)
	return digest[:]
}

func maintenanceHealthDomains(view HealthView) []string {
	domains := make([]string, len(view.Domains))
	for index, domain := range view.Domains {
		domains[index] = domain.Domain
	}
	return domains
}

func sameHealthTime(got *time.Time, want time.Time) bool {
	return got != nil && got.UTC().Equal(want.UTC())
}

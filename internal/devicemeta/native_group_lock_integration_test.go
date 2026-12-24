package devicemeta

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/groups"
)

// Pause the group edit just before its exclusive lease. It has already
// locked the departing device for the managed app removal.
type groupExitBarrier struct {
	t      *testing.T
	ready  chan uint32
	resume chan struct{}
}

func (b *groupExitBarrier) TraceQueryStart(ctx context.Context, conn *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	if strings.Contains(data.SQL, "group_protected_target_lease") && strings.Contains(data.SQL, "FOR UPDATE") {
		select {
		case b.ready <- conn.PgConn().PID():
		case <-ctx.Done():
			return ctx
		}
		select {
		case <-b.resume:
		case <-ctx.Done():
		}
	}
	return ctx
}

func (b *groupExitBarrier) TraceQueryEnd(_ context.Context, _ *pgx.Conn, data pgx.TraceQueryEndData) {
	// Both services translate database failures to their public errors.
	var pgErr *pgconn.PgError
	if errors.As(data.Err, &pgErr) && pgErr.Code == "40P01" {
		b.t.Errorf("PostgreSQL deadlock (SQLSTATE %s)", pgErr.Code)
	}
}

func TestNativeDetailsOverlapStaticGroupAppRemoval(t *testing.T) {
	t.Parallel()
	h := startDeviceMetadataSchema(t)
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	actor := seedDeviceMetadataSession(ctx, t, h, "owner")
	id, channel := seedEnrolment(ctx, t, h, "EXAMPLE-MAC", "")
	limits := groups.Limits{PageItems: 2, CursorUTF8Bytes: 1024, ResponseBytes: 4096, NameUTF8Bytes: 128, DescriptionUTF8Bytes: 512, MaximumTargets: 8}
	created, err := groups.NewService(h.ApplicationPool(), limits).Create(ctx, groups.CreateInput{
		UserID: actor.UserID, SessionID: actor.ID, Name: "Editors", EnrolmentIDs: []string{id.String()},
		IdempotencyDigest: metadataDigest("join"), RequestFingerprint: metadataDigest("editors"),
	})
	if err != nil {
		t.Fatal(err)
	}
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := h.MigrationPool().Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	unit, command, queue := uuid.New(), uuid.New(), uuid.New()
	exec(`INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES($1,8191)`, id)
	exec(`INSERT INTO mdm_apps_books_units(id,library_uid,mdm_info) VALUES($1,'fixture-exit','{}')`, unit)
	exec(`INSERT INTO mdm_apps_books_asset_bundles(adam_id,bundle_identifier,verified_at) VALUES('123456','com.example.editor',now())`)
	exec(`INSERT INTO mdm_commands(id,command_uuid,request_type,raw_payload,expires_at) VALUES($1,gen_random_uuid()::text,'InstallApplication','fixture',now()+interval '1 day')`, command)
	exec(`INSERT INTO mdm_enrolment_queue(id,enrolment_id,command_id,queue_position,state) VALUES($1,$2,$3,1,'acknowledged')`, queue, id, command)
	exec(`INSERT INTO mdm_apps_books_installs(id,unit_id,adam_id,pricing_param,enrolment_id,serial_number,queue_id,queued_at,queued_authentication_generation)
 SELECT gen_random_uuid(),$1,'123456','STDQ',$2,serial_number,$3,now(),authentication_generation FROM mdm_devices WHERE device_channel_id=$4`, unit, id, queue, channel)
	exec(`INSERT INTO mdm_apps_books_group_assignments(id,unit_id,adam_id,pricing_param,group_id,assigned_by_user_id,assigned_at,remove_on_unassign) VALUES(gen_random_uuid(),$1,'123456','STDQ',$2,$3,now(),true)`, unit, created.Group.ID, actor.UserID)

	barrier := &groupExitBarrier{t, make(chan uint32), make(chan struct{})}
	config := h.ApplicationPool().Config()
	config.ConnConfig.Tracer = barrier
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	service := newDeviceMetadataService(t, h)
	service.pool = pool
	revised := make(chan error, 1)
	go func() {
		_, err := groups.NewService(pool, limits).ReviseAt(ctx, groups.ReviseInput{
			UserID: actor.UserID, SessionID: actor.ID, GroupID: created.Group.ID, Name: "Editors", EnrolmentIDs: []string{},
			IdempotencyDigest: metadataDigest("leave"), RequestFingerprint: metadataDigest("empty"),
		}, 1)
		revised <- err
	}()
	var holder uint32
	select {
	case holder = <-barrier.ready:
	case err := <-revised:
		t.Fatalf("group edit ended before its lease: %v", err)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	edited := make(chan error, 1)
	go func() {
		department := "Operations"
		_, err := service.SetNativeDetails(ctx, actor, id.String(), "edit", map[string]*string{FieldDepartment: &department})
		edited <- err
	}()
	for {
		var waiting bool
		if err := h.AdminPool().QueryRow(ctx, `SELECT EXISTS(SELECT FROM pg_stat_activity WHERE $1=ANY(pg_blocking_pids(pid)))`, holder).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting {
			break
		}
		select {
		case err := <-edited:
			t.Fatalf("metadata edit finished before the enrolment lock was released: %v", err)
		case <-time.After(10 * time.Millisecond):
		}
	}
	close(barrier.resume)
	if err := <-revised; err != nil {
		t.Errorf("group revision: %v", err)
	}
	if err := <-edited; err != nil {
		t.Errorf("native edit: %v", err)
	}
	var department string
	var checks int
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT department,(SELECT count(*) FROM mdm_managed_app_removal_checks WHERE enrolment_id=$1) FROM mdm_enrolment_operator_details WHERE enrolment_id=$1`, id).Scan(&department, &checks); err != nil || department != "Operations" || checks != 1 {
		t.Fatalf("department=%q removal checks=%d: %v", department, checks, err)
	}
}

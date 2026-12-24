package schema_test

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/posture"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
)

func postureMigrationClockPool(ctx context.Context, t *testing.T, base *pgxpool.Pool, trace pgx.QueryTracer) *pgxpool.Pool {
	t.Helper()
	config := base.Config()
	// Keep public first so the real migration creates its objects there.
	// Explicit pg_catalog placement lets only this pool see the fixture clock.
	config.ConnConfig.RuntimeParams["search_path"] = "public,posture_migration_clock,pg_catalog"
	config.ConnConfig.Tracer = trace
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		t.Fatalf("open posture fixture clock pool: %v", err)
	}
	t.Cleanup(pool.Close)
	return pool
}

// Observe the cutoff bound by the expiry query, after the verdict and grace
// passes. Each Sweep is synchronous and this pool belongs only to this test.
type postureExpiryCutoffTrace struct{ cutoff time.Time }

func (trace *postureExpiryCutoffTrace) TraceQueryStart(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	if trace.cutoff.IsZero() && strings.Contains(data.SQL, "FROM posture_exception_expiry_receipts receipt") && len(data.Args) > 0 {
		trace.cutoff, _ = data.Args[0].(time.Time)
	}
	return ctx
}

func (*postureExpiryCutoffTrace) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

func TestPostureNotificationsMigration115Preserves114GrantsAndActivation(t *testing.T) {
	h := startEmptyParallel(t)
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	current, err := cachedSchemaSource()
	if err != nil {
		t.Fatal(err)
	}
	index := -1
	for i, step := range current.Steps {
		if step.ID == "115" {
			index = i
			break
		}
	}
	if index < 1 || current.Steps[index-1].ID != "114" {
		t.Fatal("115 must extend actual immutable114")
	}
	prior := fpSnapshotSource(t, current, index)
	target := current
	if index+1 < len(current.Steps) {
		target = fpSnapshotSource(t, current, index+1)
	}
	const predecessor = "6be882e90f77e0af4908464c4e7c3e492fe9fb8323ce7619a4c0adddad8a54e9"
	if prior.HexDigest() != predecessor || current.Steps[index].FromDigest != predecessor || current.Steps[index-1].ToDigest != predecessor || target.HexDigest() != current.Steps[index].ToDigest {
		t.Fatal("inexact114→115 chain")
	}
	fpApply(ctx, t, h, target)
	fresh := fpCatalogFingerprint(ctx, t, h)
	h.Reset(t)
	fpApply(ctx, t, h, prior)
	app := h.ApplicationPool()
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := app.Exec(ctx, q, args...); err != nil {
			t.Fatal(err)
		}
	}
	actor, enrolment, group, retired := uuid.New(), uuid.New(), uuid.New(), uuid.New()
	future, past, equal, cohort, ineligible := uuid.New(), uuid.New(), uuid.New(), uuid.New(), uuid.New()
	exec(`INSERT INTO users(id,role,state) VALUES($1,'owner','active')`, actor)
	for _, id := range []uuid.UUID{enrolment, retired} {
		exec(`INSERT INTO mdm_devices(device_channel_id,operating_system,os_version,platform,model_family,authentication_generation) VALUES($1,'macOS','27.0','macos','Mac',gen_random_uuid())`, id.String())
		exec(`INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,checked_out,topic,push_magic,token_hex,token_update_tally,last_seen_at) VALUES($1,$2,$2,'device',true,false,'topic','magic','aa',1,clock_timestamp())`, id, id.String())
	}
	tx, err := app.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{`INSERT INTO device_groups(id,name,current_revision,created_by_user_id,created_at,updated_at) VALUES($1,'Retained cohort',1,$2,clock_timestamp(),clock_timestamp())`, `INSERT INTO device_group_revisions(group_id,revision,name_snapshot,membership_digest,created_by_user_id,created_at) VALUES($1,1,'Retained cohort',sha256('retained'),$2,clock_timestamp())`} {
		if _, err := tx.Exec(ctx, q, group, actor); err != nil {
			_ = tx.Rollback(ctx)
			t.Fatal(err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	exec(`INSERT INTO device_group_enrolment_memberships(group_id,revision,enrolment_id) VALUES($1,1,$2)`, group, enrolment)
	var activation time.Time
	if err := app.QueryRow(ctx, `SELECT pg_catalog.clock_timestamp()`).Scan(&activation); err != nil {
		t.Fatal(err)
	}
	grantedAt := activation.Add(-time.Hour)
	pastExpiry := activation.Add(-time.Microsecond)
	expiry := activation.Add(2 * time.Microsecond)
	for _, grant := range []struct {
		id, subject uuid.UUID
		rule        string
		expires     time.Time
	}{
		{future, enrolment, "firewall", expiry},
		{past, enrolment, "storage-encryption", pastExpiry},
		{equal, enrolment, "storage-encryption", activation},
		{ineligible, retired, "firewall", expiry},
	} {
		exec(`INSERT INTO posture_exceptions(id,enrolment_id,policy_id,rule_id,granted_by,granted_at,expires_at) VALUES($1,$2,'macos',$3,$4,$5,$6)`, grant.id, grant.subject, grant.rule, actor, grantedAt, grant.expires)
	}
	exec(`INSERT INTO posture_cohort_exceptions(id,group_id,group_revision,policy_id,rule_id,granted_by,granted_at,expires_at) VALUES($1,$2,1,'macos','firewall',$3,$4,$5)`, cohort, group, actor, grantedAt, expiry)
	exec(`UPDATE mdm_enrolments SET checked_out=true,enabled=false,token_update_tally=0,topic=NULL,push_magic=NULL,token_hex=NULL WHERE id=$1`, retired)
	for _, grant := range []struct {
		name    string
		id      uuid.UUID
		expires time.Time
	}{
		{"device", future, expiry}, {"past", past, pastExpiry}, {"activation equality", equal, activation},
		{"retired", ineligible, expiry}, {"cohort", cohort, expiry},
	} {
		var storedGrant, storedExpiry time.Time
		if err := app.QueryRow(ctx, `SELECT granted_at, expires_at FROM posture_exceptions WHERE id=$1
			UNION ALL SELECT granted_at, expires_at FROM posture_cohort_exceptions WHERE id=$1`, grant.id).Scan(&storedGrant, &storedExpiry); err != nil {
			t.Fatalf("read 114 %s grant: %v", grant.name, err)
		}
		if !storedGrant.Equal(grantedAt) || !storedExpiry.Equal(grant.expires) {
			t.Fatalf("114 %s grant times: granted=%s expiry=%s; want %s and %s", grant.name, storedGrant, storedExpiry, grantedAt, grant.expires)
		}
	}
	retained := func() string {
		t.Helper()
		var raw string
		if err := app.QueryRow(ctx, `SELECT jsonb_build_array((SELECT jsonb_agg(to_jsonb(e) ORDER BY id) FROM posture_exceptions e),(SELECT jsonb_agg(to_jsonb(e) ORDER BY id) FROM posture_cohort_exceptions e))::text`).Scan(&raw); err != nil {
			t.Fatal(err)
		}
		return raw
	}
	before := retained()
	// The database is private to this test. Only the 115 migration and Sweep
	// clones opt into this schema. Fresh and forward applies keep normal time.
	admin := h.AdminPool()
	if _, err := admin.Exec(ctx, `
		CREATE SCHEMA posture_migration_clock;
		CREATE TABLE posture_migration_clock.instant (
			singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
			reading timestamptz NOT NULL
		);
		CREATE FUNCTION posture_migration_clock.clock_timestamp() RETURNS timestamptz LANGUAGE sql VOLATILE
			AS 'SELECT reading FROM posture_migration_clock.instant WHERE singleton';
		REVOKE EXECUTE ON FUNCTION posture_migration_clock.clock_timestamp() FROM PUBLIC;
		GRANT USAGE ON SCHEMA posture_migration_clock TO brewmdm_app, brewmdm_migration;
		GRANT SELECT ON posture_migration_clock.instant TO brewmdm_app, brewmdm_migration;
		GRANT EXECUTE ON FUNCTION posture_migration_clock.clock_timestamp() TO brewmdm_app, brewmdm_migration`); err != nil {
		t.Fatalf("install posture fixture clock: %v", err)
	}
	if _, err := admin.Exec(ctx, `INSERT INTO posture_migration_clock.instant(reading) VALUES($1)`, activation); err != nil {
		t.Fatalf("seed posture fixture clock: %v", err)
	}
	migration := postureMigrationClockPool(ctx, t, h.MigrationPool(), nil)
	if err := appschema.Apply(ctx, migration, target); err != nil {
		t.Fatalf("apply actual 115: %v", err)
	}
	assertActivation := func(stage string) {
		t.Helper()
		var got time.Time
		if err := app.QueryRow(ctx, `SELECT activated_at FROM posture_notification_activation WHERE singleton`).Scan(&got); err != nil {
			t.Fatalf("%s: read migrated activation: %v", stage, err)
		}
		if !got.Equal(activation) {
			t.Fatalf("%s: migrated activation=%s, want %s", stage, got, activation)
		}
	}
	assertActivation("115")
	if !bytes.Equal(fpCatalogFingerprint(ctx, t, h), fresh) {
		t.Fatal("114→115 catalogue differs from fresh115")
	}
	if retained() != before {
		t.Fatal("migration rewrote retained grant custody")
	}
	// Walk forward on the same database before calling the current reader.
	fpApply(ctx, t, h, current)
	assertActivation("current")
	if retained() != before {
		t.Fatal("forward chain rewrote retained grant custody")
	}
	limits, err := adminapi.PostureLimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	trace := &postureExpiryCutoffTrace{}
	sweepPool := postureMigrationClockPool(ctx, t, app, trace)
	service, err := posture.NewService(sweepPool, limits)
	if err != nil {
		t.Fatal(err)
	}
	type expiryReadback struct {
		Audits, DeviceAudit, CohortAudit                          int
		Receipts, DeviceEmitted, CohortEmitted, RetiredIneligible int
	}
	sweep := func(stage string, cutoff time.Time) expiryReadback {
		t.Helper()
		if _, err := admin.Exec(ctx, `UPDATE posture_migration_clock.instant SET reading=$1 WHERE singleton`, cutoff); err != nil {
			t.Fatalf("%s: set fixture cutoff: %v", stage, err)
		}
		trace.cutoff = time.Time{}
		if _, err := service.Sweep(ctx); err != nil {
			t.Fatalf("%s: sweep: %v", stage, err)
		}
		if !trace.cutoff.Equal(cutoff) {
			t.Fatalf("%s: selected expiry cutoff=%s, want %s", stage, trace.cutoff, cutoff)
		}
		var got expiryReadback
		if err := app.QueryRow(ctx, `WITH expired AS (
				SELECT subject_id, data,
					occurred_at=$5 AND data->>'expiresAt'=$6 AND data->>'policyId'='macos' AND data->>'ruleId'='firewall' AS matches_expiry
				FROM audit_events WHERE event_type='posture.exception.expired'
			) SELECT count(*),
			count(*) FILTER (WHERE matches_expiry AND data->>'exceptionId'=$1 AND data->>'scope'='device' AND subject_id=$2),
			count(*) FILTER (WHERE matches_expiry AND data->>'exceptionId'=$3 AND data->>'scope'='cohort' AND subject_id=$4 AND data->>'groupRevision'='1')
			FROM expired`, future.String(), enrolment, cohort.String(), group, expiry, expiry.UTC().Format(time.RFC3339Nano)).
			Scan(&got.Audits, &got.DeviceAudit, &got.CohortAudit); err != nil {
			t.Fatalf("%s: read expiry audits: %v", stage, err)
		}
		if err := app.QueryRow(ctx, `SELECT count(*),
			count(*) FILTER (WHERE exception_id=$1 AND scope='device' AND disposition='emitted' AND expires_at=$4 AND recorded_at=$4),
			count(*) FILTER (WHERE exception_id=$2 AND scope='cohort' AND disposition='emitted' AND expires_at=$4 AND recorded_at=$4),
			count(*) FILTER (WHERE exception_id=$3 AND scope='device' AND disposition='ineligible' AND expires_at=$4 AND recorded_at=$4)
			FROM posture_exception_expiry_receipts`, future, cohort, ineligible, expiry).
			Scan(&got.Receipts, &got.DeviceEmitted, &got.CohortEmitted, &got.RetiredIneligible); err != nil {
			t.Fatalf("%s: read expiry receipts: %v", stage, err)
		}
		t.Logf("posture-115-clock: %s activation=%s expiry=%s cutoff=%s %+v", stage, activation.UTC().Format(time.RFC3339Nano), expiry.UTC().Format(time.RFC3339Nano), trace.cutoff.UTC().Format(time.RFC3339Nano), got)
		return got
	}
	first := sweep("first", expiry.Add(-time.Microsecond))
	if first.Audits != 0 {
		t.Fatalf("activation retrospam=%d", first.Audits)
	}
	if first.Receipts != 0 {
		t.Fatalf("early expiry receipts=%d, want 0", first.Receipts)
	}
	// Exact whole-table totals also require silence for both the past grant
	// and the grant expiring at activation. No extra audit or receipt may fit.
	want := expiryReadback{Audits: 2, DeviceAudit: 1, CohortAudit: 1, Receipts: 3, DeviceEmitted: 1, CohortEmitted: 1, RetiredIneligible: 1}
	assertClosed := func(stage string, cutoff time.Time) {
		t.Helper()
		if got := sweep(stage, cutoff); got != want {
			t.Fatalf("%s: expiry readback=%+v, want %+v", stage, got, want)
		}
	}
	assertClosed("at expiry", expiry)
	afterExpiry := expiry.Add(time.Microsecond)
	assertClosed("after expiry", afterExpiry)
	exec(`UPDATE mdm_enrolments SET checked_out=false,enabled=true,token_update_tally=1,topic='topic',push_magic='magic',token_hex='aa' WHERE id=$1`, retired)
	service, err = posture.NewService(sweepPool, limits)
	if err != nil {
		t.Fatal(err)
	}
	assertClosed("after re-enable/restart", afterExpiry)
	assertActivation("after re-enable/restart")
	if retained() != before {
		t.Fatal("expiry producer rewrote retained grants")
	}
	_, err = app.Exec(ctx, `INSERT INTO posture_exception_expiry_receipts(scope,exception_id,expires_at,recorded_at,disposition) VALUES('device',gen_random_uuid(),clock_timestamp()-interval '1 second',clock_timestamp(),'retry')`)
	var shapeError *pgconn.PgError
	if !errors.As(err, &shapeError) || shapeError.Code != "23514" {
		t.Fatalf("open-ended disposition refusal=%v, want CHECK violation", err)
	}
	for _, q := range []string{`DELETE FROM posture_exception_expiry_receipts`, `UPDATE posture_exception_expiry_receipts SET disposition='emitted'`, `UPDATE posture_notification_activation SET activated_at=clock_timestamp()`} {
		if _, err := app.Exec(ctx, q); err == nil {
			t.Fatalf("app gained metadata rewrite power: %s", q)
		}
	}
	t.Log("actual 114→115→current: activation equality silent, expiry equality emits, restart/re-enable stays closed; grants, privileges and fresh-115 fingerprint preserved")
}

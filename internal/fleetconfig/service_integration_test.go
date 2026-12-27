package fleetconfig

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

// This crosses the production loader, strict domain seams, validator and planner
// against PostgreSQL, rather than substituting a planner that always says noop.
func TestFleetSnapshotExportAndPlan(t *testing.T) {
	ctx := context.Background()
	files := fstest.MapFS{}
	names, err := os.ReadDir("../../db/schema")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range names {
		if strings.HasSuffix(name.Name(), ".sql") {
			raw, e := os.ReadFile("../../db/schema/" + name.Name())
			if e != nil {
				t.Fatal(e)
			}
			files[name.Name()] = &fstest.MapFile{Data: raw}
		}
	}
	source, err := schema.Build(files)
	if err != nil {
		t.Fatal(err)
	}
	h := testdb.StartWithSchema(t, source)
	user, group, dynamic, brew, endpoint := uuid.New(), uuid.New(), uuid.New(), uuid.New(), uuid.New()
	pool := h.ApplicationPool()
	if _, err = pool.Exec(ctx, `WITH person AS (INSERT INTO users(id,state) VALUES ($1,'active') RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,'owner',false FROM person`, user); err != nil {
		t.Fatal(err)
	}
	if _, err = pool.Exec(ctx, `INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,enrollment_approving_owner_user_id,created_at,platform,homebrew_prefix) VALUES($1,'Mac','test','active',$2,now(),'macos','/opt/homebrew')`, endpoint, user); err != nil {
		t.Fatal(err)
	}
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	for i, id := range []uuid.UUID{group, dynamic} {
		name := []string{"Engineering", "Dynamic"}[i]
		if _, err = tx.Exec(ctx, `INSERT INTO device_groups(id,name,current_revision,created_by_user_id,created_at,updated_at) VALUES($1,$2,1,$3,now(),now())`, id, name, user); err != nil {
			t.Fatal(err)
		}
		if _, err = tx.Exec(ctx, `INSERT INTO device_group_revisions(group_id,revision,name_snapshot,membership_digest,created_by_user_id,created_at) VALUES($1,1,$2,$3,$4,now())`, id, name, make([]byte, 32), user); err != nil {
			t.Fatal(err)
		}
	}
	if _, err = tx.Exec(ctx, `INSERT INTO device_group_membership_spans(group_id,added_revision,endpoint_id) VALUES($1,1,$2)`, group, endpoint); err != nil {
		t.Fatal(err)
	}
	if _, err = tx.Exec(ctx, `INSERT INTO device_group_rules(group_id,rule,created_by_user_id,created_at,updated_at) VALUES($1,'{"predicate":{"fact":"platform","op":"equals","value":"macos"}}',$2,now(),now())`, dynamic, user); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err = pool.Exec(ctx, `INSERT INTO brewfiles(id,name,source,source_digest,authoritative,target_group_id,target_group_revision,target_group_priority,created_by_user_id,created_at,updated_at) VALUES($1,'Tools',$2,$3,false,$4,1,20,$5,now(),now())`, brew, []byte("brew \"git\"\n"), make([]byte, 32), group, user); err != nil {
		t.Fatal(err)
	}
	service, err := NewService(pool, Limits{MaximumTargets: 100})
	if err != nil {
		t.Fatal(err)
	}
	req := ExportRequest{SourceRevision: "0123456789abcdef0123456789abcdef01234567", Scope: Scope{Mode: "complete"}}
	before := fleetRowWitness(t, h)
	exported, err := service.Export(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	if len(exported.Files) != 3 {
		t.Fatalf("files=%d", len(exported.Files))
	}
	plan, err := service.Plan(ctx, PlanRequest{Root: exported.Root, Files: exported.Files})
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.Entries) != 3 {
		t.Fatalf("entries=%d", len(plan.Entries))
	}
	t.Run("browser rechecks the live administrative assignment", func(t *testing.T) {
		actor := auth.Session{UserID: uuid.NewString(), ID: uuid.NewString(), Scope: auth.GeneralSession}
		if _, err := pool.Exec(ctx, `WITH person AS (INSERT INTO users(id,state) VALUES($1,'active') RETURNING id)
			INSERT INTO access_assignments(user_id,role,limited) SELECT id,r,false FROM person CROSS JOIN (VALUES ('auditor'),('admin')) roles(r)`, actor.UserID); err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Exec(ctx, `INSERT INTO sessions(id,user_id,scope,token_digest,csrf_digest,fresh_at,last_seen_at,idle_expires_at,absolute_expires_at)
			VALUES ($1,$2,'general',sha256('export session'),sha256('export csrf'),now(),now(),'infinity','infinity')`, actor.ID, actor.UserID); err != nil {
			t.Fatal(err)
		}
		testdb.SignIn(ctx, t, pool, actor.ID)
		got, err := service.ExportBrowser(ctx, actor, req)
		if err != nil || got.BundleDigest != exported.BundleDigest {
			t.Fatalf("Admin export: digest=%s, want %s, err=%v", got.BundleDigest, exported.BundleDigest, err)
		}
		input := PlanRequest{Root: got.Root, Files: got.Files}
		if result, err := service.PlanBrowser(ctx, actor, input); err != nil || result.ObservedStateDigest != plan.ObservedStateDigest {
			t.Fatalf("Admin plan: observed=%s, want %s, err=%v", result.ObservedStateDigest, plan.ObservedStateDigest, err)
		}
		if _, err := pool.Exec(ctx, `DELETE FROM access_assignments WHERE user_id=$1 AND role='admin'`, actor.UserID); err != nil {
			t.Fatal(err)
		}
		if _, err := service.ExportBrowser(ctx, actor, req); !errors.Is(err, ErrForbidden) {
			t.Fatalf("Auditor export after Admin removal: %v", err)
		}
		if _, err := service.PlanBrowser(ctx, actor, input); !errors.Is(err, ErrForbidden) {
			t.Fatalf("Auditor plan after Admin removal: %v", err)
		}
	})
	for _, e := range plan.Entries {
		if e.Action != "noop" || e.ObservedRevision == nil || *e.ObservedRevision != 1 || !bytes.Equal(e.Before, e.After) {
			t.Fatalf("not exact noop: %+v", e)
		}
	}
	again, err := service.Export(ctx, req)
	if err != nil || again.BundleDigest != exported.BundleDigest {
		t.Fatalf("unstable export %v", err)
	}
	if after := fleetRowWitness(t, h); before != after {
		t.Fatalf("domain changed: %s != %s", before, after)
	}
	// A concurrent rule edit cannot change the snapshot used by the adapter's
	// real validator/planner. Its membership revision deliberately remains 1.
	frozen, err := pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		t.Fatal(err)
	}
	var timestamp time.Time
	if err = frozen.QueryRow(ctx, `SELECT transaction_timestamp()`).Scan(&timestamp); err != nil {
		t.Fatal(err)
	}
	query := transactionQueryer{tx: frozen, timestamp: timestamp}
	adapter := SameSnapshotAdapter{Validator: Codec{Limits: Limits{MaximumTargets: 100}}, Loader: PostgresLoader{}, Planner: Planner{}}
	first, err := adapter.Export(ctx, query, req, Limits{MaximumTargets: 100})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = pool.Exec(ctx, `UPDATE device_group_rules SET rule='{"predicate":{"fact":"architecture","op":"equals","value":"arm64"}}' WHERE group_id=$1`, dynamic); err != nil {
		t.Fatal(err)
	}
	second, err := adapter.Export(ctx, query, req, Limits{MaximumTargets: 100})
	if err != nil || first.BundleDigest != second.BundleDigest {
		t.Fatalf("snapshot drift: %v", err)
	}
	if err = frozen.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	changed, err := service.Plan(ctx, PlanRequest{Root: exported.Root, Files: exported.Files})
	if err != nil {
		t.Fatal(err)
	}
	if changed.ObservedStateDigest == plan.ObservedStateDigest {
		t.Fatal("rule configuration change not bound by canonical observation")
	}
	found := false
	for _, entry := range changed.Entries {
		if entry.Kind == "DynamicGroup" {
			found = true
			if entry.Action != "update" || entry.ObservedRevision == nil || *entry.ObservedRevision != 1 {
				t.Fatal("rule edit manufactured a membership revision")
			}
		}
	}
	if !found {
		t.Fatal("missing dynamic plan entry")
	}
	partial, err := service.Export(ctx, ExportRequest{SourceRevision: req.SourceRevision, Scope: Scope{Mode: "partial", Kinds: []string{"StaticGroup"}}})
	if err != nil || len(partial.Files) != 1 {
		t.Fatalf("explicit partial export: %v", err)
	}
	// Scope must not widen through a target reference; unsupported source fails
	// without any partial bundle or disclosure of its discarded arguments.
	_, err = service.Export(ctx, ExportRequest{SourceRevision: req.SourceRevision, Scope: Scope{Mode: "partial", Kinds: []string{"Brewfile"}}})
	requireCode(t, err, "unrepresentable-resource")
	_, err = service.Export(ctx, ExportRequest{SourceRevision: req.SourceRevision, Scope: Scope{Mode: "partial", Keys: []string{"missing"}}})
	requireCode(t, err, "not-found")
	if _, err = pool.Exec(ctx, `UPDATE brewfiles SET source=$2 WHERE id=$1`, brew, []byte("brew \"git\", args: [\"private-value\"]\n")); err != nil {
		t.Fatal(err)
	}
	failed, err := service.Export(ctx, req)
	requireCode(t, err, "unrepresentable-resource")
	if failed.BundleDigest != "" || failed.Root.Path != "" || len(failed.Files) != 0 {
		t.Fatal("partial bundle leaked")
	}
	var revision int64
	if err = pool.QueryRow(ctx, `SELECT configuration_revision FROM brewfiles WHERE id=$1`, brew).Scan(&revision); err != nil || revision != 2 {
		t.Fatalf("source revision=%d %v", revision, err)
	}
	if _, err = pool.Exec(ctx, `UPDATE brewfiles SET updated_at=clock_timestamp(),configuration_revision=900 WHERE id=$1`, brew); err == nil {
		t.Fatal("caller forged configuration revision")
	}
	if _, err = pool.Exec(ctx, `UPDATE brewfiles SET updated_at=clock_timestamp() WHERE id=$1`, brew); err != nil {
		t.Fatal(err)
	}
	if err = pool.QueryRow(ctx, `SELECT configuration_revision FROM brewfiles WHERE id=$1`, brew).Scan(&revision); err != nil || revision != 2 {
		t.Fatalf("timestamp advanced revision=%d %v", revision, err)
	}
	if _, err = pool.Exec(ctx, `UPDATE brewfiles SET source=$2 WHERE id=$1`, brew, bytes.Repeat([]byte("x"), int(fleetBounds.ResourceBytes)+1)); err != nil { // #nosec G115 -- the limits authority bounds ResourceBytes far below MaxInt.
		t.Fatal(err)
	}
	failed, err = service.Export(ctx, req)
	requireCode(t, err, "unavailable")
	if failed.BundleDigest != "" || failed.Root.Path != "" {
		t.Fatal("oversized source leaked partial bundle")
	}
	// Unselected source is neither decoded nor allowed to poison a partial export.
	_, err = service.Export(ctx, ExportRequest{SourceRevision: req.SourceRevision, Scope: Scope{Mode: "partial", Kinds: []string{"StaticGroup"}}})
	if err != nil {
		t.Fatal(err)
	}
	// A real INSERT through the exact query-only transaction wrapper is refused
	// by PostgreSQL itself; SQL text is not mistaken for read-only authority.
	read, err := pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = read.Rollback(ctx) }()
	q := transactionQueryer{tx: read}
	var id string
	err = q.QueryRow(ctx, `WITH person AS (INSERT INTO users(id,state) VALUES (gen_random_uuid(),'active') RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,'auditor',false FROM person RETURNING user_id::text`).Scan(&id)
	var pgerr *pgconn.PgError
	if !errors.As(err, &pgerr) || pgerr.Code != "25006" {
		t.Fatalf("write probe=%v", err)
	}
	t.Run("static MDM members cannot disappear from a bundle", func(t *testing.T) {
		channel, enrolment := "fixture-"+uuid.NewString(), uuid.New()
		if _, err := pool.Exec(ctx, `INSERT INTO mdm_devices(device_channel_id,platform,model_family,operating_system,os_version,authentication_generation) VALUES($1,'ios','iPad','iPadOS','26.0',gen_random_uuid())`, channel); err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Exec(ctx, `INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,supervised,topic,push_magic,token_hex,token_update_tally) VALUES($1,$2,$2,'device',true,true,'com.example.test','magic','aa',1)`, enrolment, channel); err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Exec(ctx, `INSERT INTO device_group_enrolment_membership_spans(group_id,added_revision,enrolment_id) VALUES($1,1,$2)`, group, enrolment); err != nil {
			t.Fatal(err)
		}
		failed, err := service.Export(ctx, ExportRequest{SourceRevision: req.SourceRevision, Scope: Scope{Mode: "partial", Kinds: []string{"StaticGroup"}}})
		requireCode(t, err, "unrepresentable-resource")
		if failed.BundleDigest != "" || failed.Root.Path != "" || len(failed.Files) != 0 {
			t.Fatal("export produced an incomplete static roster")
		}
		_, err = service.Plan(ctx, PlanRequest{Root: partial.Root, Files: partial.Files})
		requireCode(t, err, "unrepresentable-resource")
		if _, err := service.Export(ctx, ExportRequest{SourceRevision: req.SourceRevision, Scope: Scope{Mode: "partial", Kinds: []string{"DynamicGroup"}}}); err != nil {
			t.Fatalf("unselected static group prevented a scoped export: %v", err)
		}
	})
}

func fleetRowWitness(t *testing.T, h *testdb.Harness) string {
	t.Helper()
	result := map[string]string{}
	for _, table := range []string{"device_groups", "device_group_revisions", "device_group_memberships", "device_group_rules", "brewfiles", "policy_baselines", "policy_activation_receipts"} {
		var witness string
		err := h.ApplicationPool().QueryRow(context.Background(), `SELECT count(*)::text || ':' || md5(coalesce(string_agg(row_to_json(r)::text,'|' ORDER BY row_to_json(r)::text),'')) FROM `+table+` r`).Scan(&witness)
		if err != nil {
			t.Fatal(err)
		}
		result[table] = witness
	}
	raw, _ := json.Marshal(result)
	return string(raw)
}

func TestFleetSnapshotStatementsBounded(t *testing.T) {
	source, err := dbschema.Source()
	if err != nil {
		t.Fatal(err)
	}
	h := testdb.StartWithSchema(t, source)
	ctx := t.Context()
	pool, trace := testdb.TraceQueries(t, h.ApplicationPool(), func(string) bool { return true })
	user := uuid.New()
	if _, err := pool.Exec(ctx, `WITH person AS (INSERT INTO users(id,state) VALUES ($1,'active') RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,'owner',false FROM person`, user); err != nil {
		t.Fatal(err)
	}
	var one int
	for _, size := range []int{1, 12} {
		tx, err := pool.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		for i := range size {
			id := uuid.New()
			name := "Group " + id.String()
			if _, err = tx.Exec(ctx, `INSERT INTO device_groups(id,name,current_revision,created_by_user_id,created_at,updated_at) VALUES($1,$2,1,$3,now(),now())`, id, name, user); err != nil {
				t.Fatal(err)
			}
			if _, err = tx.Exec(ctx, `INSERT INTO device_group_revisions(group_id,revision,name_snapshot,membership_digest,created_by_user_id,created_at) VALUES($1,1,$2,$3,$4,now())`, id, name, make([]byte, 32), user); err != nil {
				t.Fatal(err)
			}
			if _, err = tx.Exec(ctx, `INSERT INTO brewfiles(id,name,source,source_digest,authoritative,target_group_id,target_group_revision,target_group_priority,created_by_user_id,created_at,updated_at) VALUES($1,$2,$3,$4,false,$5,1,$6,$7,now(),now())`, uuid.New(), "Tools "+id.String(), []byte("brew \"git\"\n"), make([]byte, 32), id, 20+i, user); err != nil {
				t.Fatal(err)
			}
		}
		trace.Take()
		snapshot, err := (PostgresLoader{}).Load(ctx, transactionQueryer{tx: tx, timestamp: time.Now()}, Scope{Mode: "complete"}, Limits{MaximumTargets: 100})
		calls, _ := trace.Take()
		if err != nil {
			t.Fatal(err)
		}
		if len(snapshot.Resources) != size*2 || len(snapshot.Dependencies) != size {
			t.Fatalf("resources=%d dependencies=%d", len(snapshot.Resources), len(snapshot.Dependencies))
		}
		for _, resource := range snapshot.Resources {
			if string(resource.OwnershipObservation) != `{"state":"unmanaged"}` {
				t.Fatal("absence not recorded")
			}
		}
		t.Logf("%d groups and pinned Brewfiles: %d statements", size, calls)
		if size == 1 {
			one = calls
		} else if calls > one {
			t.Fatalf("grew from %d to %d statements", one, calls)
		}
		if err := tx.Rollback(ctx); err != nil {
			t.Fatal(err)
		}
	}
}

package cohort

import (
	"bytes"
	"errors"
	"slices"
	"testing"

	"github.com/google/uuid"
	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/schema/fingerprinttest"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

// A database restored into a new cluster keeps the saved transaction ids while
// the cluster's own counter starts again lower. These helpers reproduce that:
// the row is inserted now and carries ids the counter has not reached.

func clonePreview(t *testing.T, h *testdb.Harness, preview string, imported bool) string {
	t.Helper()
	id := uuid.NewString()
	if _, err := h.MigrationPool().Exec(t.Context(), `WITH ahead AS (SELECT (pg_snapshot_xmax(pg_current_snapshot())::text::bigint+1000000)::text AS xid)
 INSERT INTO mdm_cohort_previews(id,actor_user_id,session_id,agent_use_id,request,source_digest,decisions,created_at,expires_at,source_snapshot)
 SELECT $2,actor_user_id,session_id,agent_use_id,request,source_digest,decisions,created_at,expires_at,CASE WHEN $3 THEN (ahead.xid||':'||ahead.xid||':')::pg_snapshot ELSE source_snapshot END
 FROM mdm_cohort_previews CROSS JOIN ahead WHERE id=$1`, preview, id, imported); err != nil {
		t.Fatal(err)
	}
	return id
}

func TestPublishRefusesAPreviewFromAnotherCluster(t *testing.T) {
	t.Parallel()
	service, h, owner, request, _ := publicationFixture(t)
	ctx := t.Context()
	preview, err := service.Preview(ctx, owner, request)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = service.Publish(ctx, owner, clonePreview(t, h, preview.ID, true), ""); !errors.Is(err, ErrConflict) {
		t.Fatalf("publish of an imported preview=%v, want conflict", err)
	}
	assertNoPublication(ctx, t, h.ApplicationPool())
	// The same preview with ids this cluster has passed is still admissible.
	if _, err = service.Publish(ctx, owner, clonePreview(t, h, preview.ID, false), ""); err != nil {
		t.Fatalf("publish of the matching preview=%v", err)
	}
}

func TestWithdrawAllRefusesAPreviewFromAnotherCluster(t *testing.T) {
	t.Parallel()
	service, h, owner, request, _ := publicationFixture(t)
	ctx := t.Context()
	engine := declarative.NewPostgresEngine(h.ApplicationPool(), false)
	service.WithMaterializer(Materializer{Declarations: engine})
	withdrawer, err := newTestWithdrawer(service)
	if err != nil {
		t.Fatal(err)
	}
	declaration := uuid.MustParse(request.Workloads[0].SourceID)
	if err = engine.Assign(ctx, declaration, withdrawalDevice(t, h, owner, "server")); err != nil {
		t.Fatal(err)
	}
	preview, err := service.Preview(ctx, owner, request)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = withdrawCurrent(ctx, withdrawer, owner, WithdrawalRequest{DeclarationID: declaration.String(), PreviewID: clonePreview(t, h, preview.ID, true)}, "withdraw-all-imported-key"); !errors.Is(err, ErrConflict) {
		t.Fatalf("withdrawal with an imported preview=%v, want conflict", err)
	}
	if got := withdrawalCount(ctx, t, h, `SELECT count(*) FROM mdm_declaration_assignments WHERE declaration_id=$1`, declaration); got != 1 {
		t.Fatalf("refused withdrawal left assignments=%d", got)
	}
	if got := withdrawalCount(ctx, t, h, `SELECT (SELECT count(*) FROM mdm_configuration_withdrawal_receipts)+(SELECT count(*) FROM mdm_declaration_operator_receipts WHERE operation='unassign')`); got != 0 {
		t.Fatalf("refused withdrawal wrote receipts=%d", got)
	}
	result, err := withdrawCurrent(ctx, withdrawer, owner, WithdrawalRequest{DeclarationID: declaration.String(), PreviewID: clonePreview(t, h, preview.ID, false)}, "withdraw-all-matching-key")
	if err != nil || result.Withdrawn.Direct != 1 {
		t.Fatalf("withdrawal with the matching preview=%+v err=%v", result, err)
	}
}

// A restored movement keeps an id above every new snapshot. It must refuse a
// preview taken before it arrived and must not refuse one taken after.
func TestImportedMovementRefusesOnlyEarlierPreviews(t *testing.T) {
	t.Parallel()
	service, h, owner, request, _ := publicationFixture(t)
	ctx := t.Context()
	earlier, err := service.Preview(ctx, owner, request)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = h.MigrationPool().Exec(ctx, `INSERT INTO mdm_cohort_source_movements(source_name,operation,writer_xid)
 VALUES('mdm_devices','UPDATE',(pg_snapshot_xmax(pg_current_snapshot())::text::bigint+1000000)::text::xid8)`); err != nil {
		t.Fatal(err)
	}
	if _, err = service.Publish(ctx, owner, earlier.ID, ""); !errors.Is(err, ErrConflict) {
		t.Fatalf("publish of a preview older than the imported movement=%v, want conflict", err)
	}
	assertNoPublication(ctx, t, h.ApplicationPool())
	later, err := service.Preview(ctx, owner, request)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = service.Publish(ctx, owner, later.ID, ""); err != nil {
		t.Fatalf("publish of a preview newer than the imported movement=%v", err)
	}
}

// The recovery this follows is the one before the local sign-in tables go
// (#1670, #1671 AC3): restore the backup, then upgrade it. The preview that came
// with the backup stays unusable, and new previews work and are still fenced.
// The dump and restore are real. The restored database shares the fixture's
// cluster, so clonePreview supplies the ids another cluster would have saved.
func TestRestoredBackupRefusesItsPreviewsAfterTheSignInUpgrade(t *testing.T) {
	t.Parallel()
	source, err := dbschema.Source()
	if err != nil {
		t.Fatal(err)
	}
	index := slices.IndexFunc(source.Steps, func(step appschema.Step) bool {
		return bytes.Contains(step.SQL, []byte("DROP TABLE public.nonproduction_oidc_seed;"))
	})
	if index < 0 {
		t.Fatal("missing local sign-in retirement migration")
	}
	ctx := t.Context()
	saved := testdb.StartWithSchema(t, fingerprinttest.SnapshotSource(t, source, index))
	user := uuid.New()
	// The snapshot predates both assignment storage and current_role_event_id.
	if _, err := saved.ApplicationPool().Exec(ctx, `INSERT INTO users(id,role,state) VALUES($1,'owner','active')`, user); err != nil {
		t.Fatal(err)
	}
	priorOwner := signInCohortUser(t, saved, user, uuid.New())
	_, _, _, request, _ := publicationFixtureOn(t, saved, priorOwner, func(issuance uuid.UUID) error {
		_, err := saved.ApplicationPool().Exec(ctx, `INSERT INTO mdm_cohort_profile_roles(issuance_id,role,actor_user_id,session_id,annotated_at) VALUES($1,'server',$2,$3,clock_timestamp())`, issuance, user, priorOwner.ID)
		return err
	})
	// Today's code cannot preview on the old schema, so an upgraded copy makes
	// the preview and its row goes into the database that is backed up.
	upgraded := saved.RestoredCopy(t)
	fingerprinttest.Apply(ctx, t, upgraded, source)
	// Use the same fresh session on both copies, independent of upgrade revocations.
	sid := uuid.New()
	owner := signInCohortUser(t, upgraded, user, sid)
	previewer, err := NewService(upgraded.ApplicationPool())
	if err != nil {
		t.Fatal(err)
	}
	preview, err := previewer.Preview(ctx, owner, request)
	if err != nil {
		t.Fatal(err)
	}
	var row string
	if err = upgraded.MigrationPool().QueryRow(ctx, `SELECT to_jsonb(p)::text FROM mdm_cohort_previews p WHERE id=$1`, preview.ID).Scan(&row); err != nil {
		t.Fatal(err)
	}
	if _, err = saved.MigrationPool().Exec(ctx, `INSERT INTO mdm_cohort_previews SELECT (jsonb_populate_record(NULL::mdm_cohort_previews,$1::text::jsonb)).*`, row); err != nil {
		t.Fatal(err)
	}
	imported := clonePreview(t, saved, preview.ID, true)

	h := saved.RestoredCopy(t)
	fingerprinttest.Apply(ctx, t, h, source)
	owner = signInCohortUser(t, h, user, sid)
	service, err := NewService(h.ApplicationPool())
	if err != nil {
		t.Fatal(err)
	}
	if _, err = service.Publish(ctx, owner, imported, ""); !errors.Is(err, ErrConflict) {
		t.Fatalf("publish of the backup's preview=%v, want conflict", err)
	}
	stale, err := service.Preview(ctx, owner, request)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = h.ApplicationPool().Exec(ctx, `UPDATE mdm_devices SET os_version='27.1'`); err != nil {
		t.Fatal(err)
	}
	if _, err = service.Publish(ctx, owner, stale.ID, ""); !errors.Is(err, ErrConflict) {
		t.Fatalf("publish after a device changed=%v, want conflict", err)
	}
	assertNoPublication(ctx, t, h.ApplicationPool())
	fresh, err := service.Preview(ctx, owner, request)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = service.Publish(ctx, owner, fresh.ID, ""); err != nil {
		t.Fatalf("publish of a new preview=%v", err)
	}
}

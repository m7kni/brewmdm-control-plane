package cohort

import (
	"context"
	"crypto/sha256"
	"errors"
	"reflect"
	"regexp"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/codeownership"
	"github.com/m7kni/brewmdm-control-plane/internal/groups"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/appsbooks"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	protocolruntime "github.com/m7kni/brewmdm-protocol/go/protocol"
)

// These are independently specified schema keys, not a copy of sourceTables.
var appsSourceKeys = map[string][]string{
	"mdm_app_management_ownership":         {"enrolment_id", "bundle_identifier"},
	"mdm_apps_books_assignments":           {"unit_id", "adam_id", "pricing_param", "serial_number"},
	"mdm_apps_books_custody_events":        {"id"},
	"mdm_apps_books_custody_heads":         {"unit_id"},
	"mdm_apps_books_custody_records":       {"id"},
	"mdm_apps_books_job_assignments":       {"job_id", "adam_id", "pricing_param", "serial_number"},
	"mdm_apps_books_jobs":                  {"id"},
	"mdm_apps_books_notifications":         {"unit_id", "notification_id"},
	"mdm_apps_books_units":                 {"id"},
	"mdm_apps_books_webhook_auth_receipts": {"unit_id", "notification_id"},
	"mdm_apps_books_webhook_eligibility":   {"version_id"},
	"mdm_apps_books_webhook_endpoints":     {"id"},
}

func seedAppsJob(t *testing.T, h *testdb.Harness) (uuid.UUID, uuid.UUID) {
	t.Helper()
	ctx := t.Context()
	unit, job := uuid.New(), uuid.New()
	err := pgx.BeginFunc(ctx, h.ApplicationPool(), func(tx pgx.Tx) error {
		if err := appsbooks.RegisterUnitTx(ctx, tx, appsbooks.Unit{ID: unit.String(), UID: "fence-" + unit.String(), MdmInfo: appsbooks.MdmInfo{ID: "fence-service", Name: "BrewMDM", Metadata: "fixture-instance"}}); err != nil {
			return err
		}
		return appsbooks.PrepareTx(ctx, tx, unit, job, appsbooks.Associate, []appsbooks.Assignment{{AdamID: "123456", PricingParam: "STDQ", SerialNumber: "fence-fixture-serial"}})
	})
	if err != nil {
		t.Fatal(err)
	}
	return unit, job
}

func assertAppsPublicationRolledBack(t *testing.T, h *testdb.Harness) {
	t.Helper()
	var effects int
	err := h.ApplicationPool().QueryRow(t.Context(), `SELECT
 (SELECT count(*) FROM mdm_cohort_publications)+(SELECT count(*) FROM mdm_cohort_publication_decisions)+
 (SELECT count(*) FROM mdm_cohort_desired_revisions)+(SELECT count(*) FROM mdm_cohort_desired_heads)+
 (SELECT count(*) FROM mdm_cohort_target_heads)+(SELECT count(*) FROM mdm_cohort_outbox)+
 (SELECT count(*) FROM mdm_cohort_native_receipts)`).Scan(&effects)
	if err != nil || effects != 0 {
		t.Fatalf("publication rollback effects=%d err=%v", effects, err)
	}
}

func TestAppsSourceFenceRefusesActiveAndSnapshotInvisibleWriters(t *testing.T) {
	t.Parallel()
	for _, activeAtFence := range []bool{true, false} {
		name := "active_at_preview_committed_before_publish"
		if activeAtFence {
			name = "active_at_final_fence"
		}
		t.Run(name, func(t *testing.T) {
			s, h, owner, request, _ := publicationFixture(t)
			unit, job := seedAppsJob(t, h)
			ctx := t.Context()
			writer, err := h.ApplicationPool().Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = writer.Rollback(ctx) }()
			if err = appsbooks.ReleasePreparedTx(ctx, writer, unit, job, appsbooks.NotSent); err != nil {
				t.Fatal(err)
			}
			preview, err := s.Preview(ctx, owner, request)
			if err != nil || !preview.Publishable {
				t.Fatalf("preview=%+v err=%v", preview, err)
			}
			if !activeAtFence {
				if err = writer.Commit(ctx); err != nil {
					t.Fatal(err)
				}
			}
			if _, err = s.Publish(ctx, owner, preview.ID, ""); !errors.Is(err, ErrConflict) {
				t.Fatalf("Apps writer escaped source fence: %v", err)
			}
			assertAppsPublicationRolledBack(t, h)
		})
	}
}

func TestAppsSourceFenceRefusesABAAndUnexpectedOwnReceipt(t *testing.T) {
	t.Parallel()
	t.Run("job_ABA", func(t *testing.T) {
		s, h, owner, request, _ := publicationFixture(t)
		unit, job := seedAppsJob(t, h)
		ctx := t.Context()
		preview, err := s.Preview(ctx, owner, request)
		if err != nil {
			t.Fatal(err)
		}
		var before, after string
		if err = h.ApplicationPool().QueryRow(ctx, `SELECT to_jsonb(j)::text FROM mdm_apps_books_jobs j WHERE id=$1`, job).Scan(&before); err != nil {
			t.Fatal(err)
		}
		if err = pgx.BeginFunc(ctx, h.ApplicationPool(), func(tx pgx.Tx) error {
			return appsbooks.ReleasePreparedTx(ctx, tx, unit, job, appsbooks.NotSent)
		}); err != nil {
			t.Fatal(err)
		}
		// Controlled compensation returns the complete row to exactly A; a
		// current-row digest cannot distinguish this history from no movement.
		if _, err = h.ApplicationPool().Exec(ctx, `UPDATE mdm_apps_books_jobs SET state='prepared',release_reason=NULL,completed_at=NULL WHERE id=$1`, job); err != nil {
			t.Fatal(err)
		}
		if err = h.ApplicationPool().QueryRow(ctx, `SELECT to_jsonb(j)::text FROM mdm_apps_books_jobs j WHERE id=$1`, job).Scan(&after); err != nil || before != after {
			t.Fatalf("fixture did not restore exact row: %v", err)
		}
		if _, err = s.Publish(ctx, owner, preview.ID, ""); !errors.Is(err, ErrConflict) {
			t.Fatalf("Apps ABA escaped source fence: %v", err)
		}
		assertAppsPublicationRolledBack(t, h)
	})
	t.Run("unexpected_immutable_receipt", func(t *testing.T) {
		s, h, owner, request, _ := publicationFixture(t)
		unit, _ := seedAppsJob(t, h)
		ctx := t.Context()
		preview, err := s.Preview(ctx, owner, request)
		if err != nil {
			t.Fatal(err)
		}
		receipt := uuid.New()
		s.beforeFence = func(ctx context.Context, tx pgx.Tx) error {
			_, err := tx.Exec(ctx, `INSERT INTO mdm_apps_books_custody_events(id,unit_id,kind,actor_id,revision,eligibility_revision) VALUES($1,$2,'quarantined',$3,0,0)`, receipt, unit, owner.UserID)
			return err
		}
		if _, err = s.Publish(ctx, owner, preview.ID, ""); !errors.Is(err, ErrConflict) {
			t.Fatalf("unexpected own Apps receipt exempted: %v", err)
		}
		assertAppsPublicationRolledBack(t, h)
		var exists bool
		if err = h.ApplicationPool().QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_apps_books_custody_events WHERE id=$1)`, receipt).Scan(&exists); err != nil || exists {
			t.Fatalf("unexpected Apps receipt survived rollback: exists=%v err=%v", exists, err)
		}
		// Normal publication needs no allowance for an Apps row: accepting it
		// still emits the exact desired revision, target grant and no receipt.
		s.beforeFence = nil
		p, err := s.Publish(ctx, owner, preview.ID, "")
		if err != nil || p.Pending != 1 {
			t.Fatalf("unchanged Apps inputs refused: %+v %v", p, err)
		}
		var grants int
		if err = h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_cohort_target_heads h JOIN mdm_cohort_outbox o ON o.id=h.authority_outbox_id JOIN mdm_cohort_desired_revisions r ON r.id=h.effective_revision_id WHERE r.publication_id=$1 AND o.state='pending'`, p.ID).Scan(&grants); err != nil || grants != 1 {
			t.Fatalf("unchanged publication lost exact target grant: %d %v", grants, err)
		}
	})
}

func TestAppsSourceRegistryKeysTriggersAndPrivileges(t *testing.T) {
	t.Parallel()
	h := cohortDB(t)
	ctx := t.Context()
	tx, err := h.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err = verifySourceRegistry(ctx, tx); err != nil {
		t.Fatal(err)
	}
	if _, err = tx.Exec(ctx, `SELECT lock_mdm_cohort_sources()`); err != nil {
		t.Fatalf("application-role fence: %v", err)
	}
	var lockDefinition string
	if err = tx.QueryRow(ctx, `SELECT prosrc FROM pg_proc WHERE oid='lock_mdm_cohort_sources()'::regprocedure`).Scan(&lockDefinition); err != nil {
		t.Fatal(err)
	}
	if locked := regexp.MustCompile(`public\.[a-z_]+`).FindAllString(lockDefinition, -1); !reflect.DeepEqual(locked, sourceTables) {
		t.Fatalf("fixed fence differs from verified registry/Go source set: %v", locked)
	}
	for table, expected := range appsSourceKeys {
		var registered, primary []string
		var movement, truncate, publicFunction, canEditRegistry bool
		err = tx.QueryRow(ctx, `SELECT r.key_columns,
 (SELECT array_agg(a.attname::text ORDER BY k.ordinality) FROM pg_index i CROSS JOIN LATERAL unnest(i.indkey) WITH ORDINALITY k(attnum,ordinality) JOIN pg_attribute a ON a.attrelid=i.indrelid AND a.attnum=k.attnum WHERE i.indrelid=('public.'||$1)::regclass AND i.indisprimary),
 EXISTS(SELECT 1 FROM pg_trigger WHERE tgrelid=('public.'||$1)::regclass AND tgname='mdm_cohort_source_movement' AND tgtype=29 AND tgenabled='O' AND tgfoid='record_mdm_cohort_source_movement()'::regprocedure),
 EXISTS(SELECT 1 FROM pg_trigger WHERE tgrelid=('public.'||$1)::regclass AND tgname='mdm_cohort_source_no_truncate' AND tgtype=34 AND tgenabled='O' AND tgfoid='refuse_mdm_cohort_receipt_mutation()'::regprocedure),
 EXISTS(SELECT 1 FROM pg_proc p CROSS JOIN LATERAL aclexplode(COALESCE(p.proacl,acldefault('f',p.proowner))) x WHERE p.oid='lock_mdm_cohort_sources()'::regprocedure AND x.grantee=0 AND x.privilege_type='EXECUTE'),
 has_table_privilege(current_user,'mdm_cohort_source_registry','INSERT,UPDATE,DELETE')
 FROM mdm_cohort_source_registry r WHERE source_name=$1`, table).Scan(&registered, &primary, &movement, &truncate, &publicFunction, &canEditRegistry)
		if err != nil || !reflect.DeepEqual(registered, expected) || !reflect.DeepEqual(primary, expected) || !movement || !truncate || publicFunction || canEditRegistry {
			t.Errorf("source %s keys=%v primary=%v movement=%v truncate=%v public=%v editable=%v err=%v", table, registered, primary, movement, truncate, publicFunction, canEditRegistry, err)
		}
	}
	var nonSources int
	if err = tx.QueryRow(ctx, `SELECT count(*) FROM mdm_cohort_source_registry WHERE source_name=ANY($1)`, []string{"fleet_config_resource_ownership", "fleet_config_ownership_suspensions", "brewfile_policy_contributions"}).Scan(&nonSources); err != nil || nonSources != 0 {
		t.Fatalf("explicit non-source classification drift: %d %v", nonSources, err)
	}
	if err = tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	// The migration owner could TRUNCATE absent the trigger. Savepoints keep
	// each actual statement isolated, including its FK cascade closure.
	admin, err := h.MigrationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = admin.Rollback(ctx) }()
	for table := range appsSourceKeys {
		if _, err = admin.Exec(ctx, `SAVEPOINT truncate_proof`); err != nil {
			t.Fatal(err)
		}
		_, err = admin.Exec(ctx, "TRUNCATE "+pgx.Identifier{"public", table}.Sanitize()+" CASCADE")
		var pgerr *pgconn.PgError
		if !errors.As(err, &pgerr) || pgerr.Code != "P0001" || pgerr.Message != "cohort receipts are immutable" {
			t.Errorf("source %s TRUNCATE lacked source refusal: %v", table, err)
		}
		if _, err = admin.Exec(ctx, `ROLLBACK TO SAVEPOINT truncate_proof`); err != nil {
			t.Fatal(err)
		}
	}
}

func TestCohortOwnershipOnlyMovementIsNotGroupSourceMovement(t *testing.T) {
	t.Parallel()
	s, h, owner, request, enrolment := publicationFixture(t)
	ctx := t.Context()
	var endpoint string
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT agent_device_id::text FROM mdm_agent_device_correlations WHERE device_channel_id=(SELECT device_channel_id FROM mdm_enrolments WHERE id=$1)`, enrolment).Scan(&endpoint); err != nil {
		t.Fatal(err)
	}
	limits, err := adminapi.LimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	manager := groups.NewService(h.ApplicationPool(), groups.Limits{PageItems: limits.PageItems, CursorUTF8Bytes: limits.CursorUTF8Bytes, ResponseBytes: limits.ResponseBytes, NameUTF8Bytes: limits.DeviceGroupNameUTF8Bytes, DescriptionUTF8Bytes: limits.DeviceGroupDescriptionUTF8Bytes, MaximumTargets: protocolruntime.OperationCommandOperationTargets})
	digest := sha256.Sum256([]byte(uuid.NewString()))
	created, err := manager.Create(ctx, groups.CreateInput{UserID: owner.UserID, SessionID: owner.ID, Name: "Ownership source boundary", EndpointIDs: []string{endpoint}, IdempotencyDigest: digest[:], RequestFingerprint: digest[:]})
	if err != nil {
		t.Fatal(err)
	}
	group := uuid.MustParse(created.Group.ID)
	request.Workloads[0].IncludeGroups = []string{group.String()}
	token, receipt := uuid.New(), uuid.New()
	if _, err = h.ApplicationPool().Exec(ctx, `INSERT INTO api_tokens(id,name,token_digest,created_by_user_id,created_at,expires_at) VALUES($1,'source boundary fixture',$2,$3,now(),now()+interval '1 hour')`, token, digest[:], owner.UserID); err != nil {
		t.Fatal(err)
	}
	if _, err = h.ApplicationPool().Exec(ctx, `INSERT INTO fleet_config_apply_receipts(id,idempotency_digest,request_digest,token_id,token_scope,minted_by_user_id,instance_id,source_revision,plan_digest,bundle_digest,observed_state_digest,applied_at,receipt) SELECT $1,$2,$2,$3,'fleet-config:apply',$4,instance_id,$5,$2,$2,$2,now(),'{}'::bytea FROM brewmdm_instance_identity WHERE singleton`, receipt, digest[:], token, owner.UserID, "0123456789abcdef0123456789abcdef01234567"); err != nil {
		t.Fatal(err)
	}
	adopt := func() {
		t.Helper()
		if err := pgx.BeginFunc(ctx, h.ApplicationPool(), func(tx pgx.Tx) error {
			var locked uuid.UUID
			if err := tx.QueryRow(ctx, `SELECT id FROM device_groups WHERE id=$1 FOR UPDATE`, group).Scan(&locked); err != nil {
				return err
			}
			return codeownership.RecordApplyTx(ctx, tx, receipt, []codeownership.Adoption{{Key: "cohort-source-boundary", Class: "group", ID: group, Desired: []byte(`{"kind":"StaticGroup"}`)}})
		}); err != nil {
			t.Fatal(err)
		}
	}
	suspend := func() {
		t.Helper()
		if _, err := codeownership.NewService(h.ApplicationPool()).Suspend(ctx, codeownership.SuspendInput{UserID: owner.UserID, SessionID: owner.ID, Class: "group", ResourceID: group.String(), Reason: "Fixture source classification"}); err != nil {
			t.Fatal(err)
		}
	}
	adopt()
	preview, err := s.Preview(ctx, owner, request)
	if err != nil || preview.Counts.Included != 1 {
		t.Fatalf("owned group preview=%+v err=%v", preview, err)
	}
	suspend()
	if _, err = s.Publish(ctx, owner, preview.ID, ""); err != nil {
		t.Fatalf("ownership-only suspension invalidated source facts: %v", err)
	}
	preview, err = s.Preview(ctx, owner, request)
	if err != nil {
		t.Fatal(err)
	}
	adopt()
	if _, err = s.Publish(ctx, owner, preview.ID, ""); err != nil {
		t.Fatalf("ownership-only re-adoption invalidated source facts: %v", err)
	}
	preview, err = s.Preview(ctx, owner, request)
	if err != nil {
		t.Fatal(err)
	}
	suspend()
	digest = sha256.Sum256([]byte("changed-membership"))
	if _, err = manager.Revise(ctx, groups.ReviseInput{UserID: owner.UserID, SessionID: owner.ID, GroupID: group.String(), Name: created.Group.Name, EndpointIDs: []string{}, IdempotencyDigest: digest[:], RequestFingerprint: digest[:]}); err != nil {
		t.Fatal(err)
	}
	if _, err = s.Publish(ctx, owner, preview.ID, ""); !errors.Is(err, ErrConflict) {
		t.Fatalf("real group change escaped existing source fence: %v", err)
	}
	var published int
	if err = h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_cohort_publications`).Scan(&published); err != nil || published != 2 {
		t.Fatalf("stale group publication leaked: %d %v", published, err)
	}
}

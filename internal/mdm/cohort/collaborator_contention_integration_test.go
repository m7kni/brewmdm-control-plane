package cohort

import (
	"crypto/sha256"
	"errors"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/groups"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/appinstall"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/layercompose"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiles"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	protocolruntime "github.com/m7kni/brewmdm-protocol/go/protocol"
)

func contentionGroupClaim(t *testing.T, s *Service, owner auth.Session) {
	t.Helper()
	ctx := t.Context()
	limits, err := adminapi.LimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	manager := groups.NewService(s.pool, groups.Limits{PageItems: limits.PageItems, CursorUTF8Bytes: limits.CursorUTF8Bytes, ResponseBytes: limits.ResponseBytes, NameUTF8Bytes: limits.DeviceGroupNameUTF8Bytes, DescriptionUTF8Bytes: limits.DeviceGroupDescriptionUTF8Bytes, MaximumTargets: protocolruntime.OperationCommandOperationTargets})
	digest := sha256.Sum256([]byte("contention group"))
	group, err := manager.Create(ctx, groups.CreateInput{UserID: owner.UserID, SessionID: owner.ID, Name: "Contended native group", IdempotencyDigest: digest[:], RequestFingerprint: digest[:]})
	if err != nil {
		t.Fatal(err)
	}
	if err := manager.SetRule(ctx, groups.SetRuleInput{UserID: owner.UserID, SessionID: owner.ID, GroupID: group.Group.ID, Rule: groups.Rule{Predicate: &groups.Predicate{Fact: "platform", Op: "equals", Value: "macos"}}}); err != nil {
		t.Fatal(err)
	}
	author := layercompose.NewAuthoring(s.pool, s.profileValidator, nil)
	if _, err := author.SetGroupPriority(ctx, owner, uuid.MustParse(group.Group.ID), 1, "contention-group-priority"); err != nil {
		t.Fatal(err)
	}
	profile := regressionPPPC(t, s, "Allow")
	var raw []byte
	if err := s.pool.QueryRow(ctx, `SELECT raw_profile FROM mdm_profiles WHERE id=$1`, profile.SourceID).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	if _, err := author.Create(ctx, owner, layercompose.AssignmentInput{SelectorKind: "group", GroupID: uuid.MustParse(group.Group.ID), DisplayName: "Native group claim", ProfileRaw: raw}, "contention-native-group-claim"); err != nil {
		t.Fatal(err)
	}
}

func contentionFileVaultClaim(t *testing.T, s *Service, owner auth.Session, enrolment uuid.UUID) {
	t.Helper()
	ctx := t.Context()
	certificate := []byte("synthetic-public-certificate")
	digest := sha256.Sum256(certificate)
	if _, err := s.pool.Exec(ctx, `INSERT INTO mdm_filevault_escrow_keys(id,epoch,state,certificate_der,certificate_digest,dek_generation,aad_version,key_nonce,key_ciphertext,key_tag) VALUES($1,1,'active',$2,$3,1,1,$4,$5,$6)`, uuid.New(), certificate, digest[:], make([]byte, 12), []byte{1}, make([]byte, 16)); err != nil {
		t.Fatal(err)
	}
	service, err := profiles.NewService(profiles.NewPostgresStore(s.pool, audit.NewPostgresAppender()), s.profileValidator)
	if err != nil {
		t.Fatal(err)
	}
	service.SetLayerAdapter(layercompose.NewAuthoring(s.pool, s.profileValidator, nil))
	request := profiles.FileVaultEditorSaveRequest{EnrolmentID: enrolment.String(), DisplayName: "FileVault custody", ProfileIdentifier: "com.example.contention-filevault", Payload: []byte(`{"mode":"escrow_only","location":"IT"}`)}
	created, err := service.SaveFileVaultEditor(ctx, owner, request, "contention-filevault-create")
	if err != nil {
		t.Fatal(err)
	}
	var profile uuid.UUID
	assignment := uuid.MustParse(created.Assignment.LayerAssignmentID)
	if err := s.pool.QueryRow(ctx, `SELECT profile_id FROM mdm_layer_assignment_revisions WHERE assignment_id=$1 AND revision=1`, assignment).Scan(&profile); err != nil {
		t.Fatal(err)
	}
	if err := store.WithTx(ctx, s.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		_, _, bound, err := profiles.FileVaultSourceBindingTx(ctx, tx, enrolment, assignment, profile, 1)
		if err != nil || !bound {
			t.Fatalf("fixture has no valid FileVault binding: %v %v", bound, err)
		}
		_, _, _, err = profiles.FileVaultSourceBindingTx(ctx, tx, enrolment, uuid.New(), profile, 1)
		if !errors.Is(err, profiles.ErrInvalidProfile) || ordinaryContention(err) {
			t.Fatalf("missing FileVault document is not a semantic refusal: %v", err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

// The ordinary app caller must retain its public domain identity without losing
// the real SQLSTATE inside it. No materializer diagnostic or injected error is used.
func TestNativeAppReadContentionKeepsOpaqueDomainAndSQLCause(t *testing.T) {
	t.Parallel()
	s, h, owner, _, enrolment := publicationFixture(t)
	ctx := t.Context()
	service, err := appinstall.NewService(s.pool, "https://console.example.test")
	if err != nil {
		t.Fatal(err)
	}
	input := appinstall.Input{EnrolmentID: enrolment.String(), Package: appinstall.Package{URL: "https://packages.example.test/cohort.pkg", SHA256: sha256.Sum256([]byte("package")), Size: 17}, BundleIdentifier: "com.example.contention", ExpectedVersion: "1"}
	run := func() error {
		return store.WithTx(ctx, s.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
			if err := s.timeouts(ctx, tx); err != nil {
				return err
			}
			scope, err := mdm.LockTargetMutationScope(ctx, tx, mdm.TargetMutationPlan{EnrolmentIDs: []uuid.UUID{enrolment}})
			if err != nil {
				return err
			}
			_, err = service.CreateTx(ctx, tx, scope, owner, input)
			return err
		})
	}
	before := materialisationSnapshot(t, s)
	blocker, err := h.MigrationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = blocker.Rollback(ctx) }()
	if _, err := blocker.Exec(ctx, `LOCK TABLE mdm_issued_access_rights IN ACCESS EXCLUSIVE MODE`); err != nil {
		t.Fatal(err)
	}
	err = run()
	var pgErr *pgconn.PgError
	if !errors.Is(err, appinstall.ErrInvalidDelivery) || !errors.As(err, &pgErr) || pgErr.Code != "55P03" || err.Error() != appinstall.ErrInvalidDelivery.Error() {
		t.Fatalf("app read must preserve domain and SQLSTATE with opaque text: %v", err)
	}
	if err := blocker.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	assertMaterialisationSnapshot(t, s, before)
	if err := run(); err != nil {
		t.Fatalf("app create after contention clears: %v", err)
	}
	var count int
	if err := s.pool.QueryRow(ctx, `SELECT count(*) FROM mdm_enterprise_application_deliveries WHERE enrolment_id=$1`, enrolment).Scan(&count); err != nil || count != 1 {
		t.Fatalf("native app effects=%d err=%v", count, err)
	}
	// A real rights refusal remains semantic, not ordinary contention.
	if _, err := h.MigrationPool().Exec(ctx, `UPDATE mdm_issued_access_rights SET rights_mask=0 WHERE enrolment_id=$1`, enrolment); err != nil {
		t.Fatal(err)
	}
	if err := run(); !errors.Is(err, appinstall.ErrForbidden) || ordinaryContention(err) {
		t.Fatalf("rights refusal changed: %v", err)
	}
}

func TestExternalGroupReadContentionKeepsOpaqueDomainAndSQLCause(t *testing.T) {
	t.Parallel()
	s, h, _, _, _ := publicationFixture(t)
	ctx := t.Context()
	blocker, err := h.MigrationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = blocker.Rollback(ctx) }()
	if _, err := blocker.Exec(ctx, `LOCK TABLE external_device_metadata_provider_configurations IN ACCESS EXCLUSIVE MODE`); err != nil {
		t.Fatal(err)
	}
	err = store.WithTx(ctx, s.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		if err := s.timeouts(ctx, tx); err != nil {
			return err
		}
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return err
		}
		_, _, err = groups.PreviewVerdictsTx(ctx, tx, groups.Rule{Predicate: &groups.Predicate{Fact: "external_group", Op: "present", Value: uuid.NewString()}}, now)
		return err
	})
	var pgErr *pgconn.PgError
	if !errors.Is(err, groups.ErrUnavailable) || !errors.As(err, &pgErr) || pgErr.Code != "55P03" || err.Error() != groups.ErrUnavailable.Error() {
		t.Fatalf("external group read must preserve domain and SQLSTATE with opaque text: %v", err)
	}
}

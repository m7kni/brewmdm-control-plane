package layercompose

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"io/fs"
	"math/big"
	"os"
	"sync"
	"testing"
	"testing/fstest"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiles"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb/rolefixture"
	"github.com/micromdm/plist"
)

var (
	layerSchemaOnce   sync.Once
	layerSchemaSource appschema.Source
	layerSchemaErr    error
)

func layerHarness(t *testing.T) *testdb.Harness {
	t.Helper()
	layerSchemaOnce.Do(func() {
		files := fstest.MapFS{}
		root := os.DirFS("../../../db/schema")
		names, err := fs.Glob(root, "*.sql")
		if err != nil {
			layerSchemaErr = err
			return
		}
		for _, name := range names {
			content, readErr := fs.ReadFile(root, name)
			if readErr != nil {
				layerSchemaErr = readErr
				return
			}
			files[name] = &fstest.MapFile{Data: content}
		}
		layerSchemaSource, layerSchemaErr = appschema.Build(files)
	})
	if layerSchemaErr != nil {
		t.Fatal(layerSchemaErr)
	}
	return testdb.StartWithSchema(t, layerSchemaSource)
}

func layerSession(t *testing.T, h *testdb.Harness, role string) auth.Session {
	t.Helper()
	ctx := context.Background()
	user, session := uuid.New(), uuid.New()
	if _, err := rolefixture.Create(ctx, h.ApplicationPool(), rolefixture.RoleSpec{UserID: user, Role: role}); err != nil {
		t.Fatal(err)
	}
	token, csrf := sha256.Sum256([]byte("token:"+session.String())), sha256.Sum256([]byte("csrf:"+session.String()))
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO sessions(id,user_id,scope,token_digest,csrf_digest,fresh_at,idle_expires_at,absolute_expires_at) VALUES($1,$2,'general',$3,$4,clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp()+interval '1 day')`, session, user, token[:], csrf[:]); err != nil {
		t.Fatal(err)
	}
	testdb.SignIn(ctx, t, h.ApplicationPool(), session)
	return auth.Session{ID: session.String(), UserID: user.String(), Scope: authz.GeneralSession}
}

var layerStatusSignerDER = func() []byte {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		panic(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(243), NotBefore: time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC), NotAfter: time.Date(2100, 1, 1, 0, 0, 0, 0, time.UTC), KeyUsage: x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, template, template, public, private)
	if err != nil {
		panic(err)
	}
	return der
}()

func layerEnrolment(t *testing.T, h *testdb.Harness) uuid.UUID {
	t.Helper()
	ctx := context.Background()
	id, channel := uuid.New(), "layer-"+uuid.NewString()
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_devices(device_channel_id,serial_number,model_identifier,operating_system,os_version,platform,model_family,authentication_generation) VALUES($1,'SERIAL','Mac1','macOS','14.0','macos','Mac',gen_random_uuid())`, channel); err != nil {
		t.Fatal(err)
	}
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,topic,push_magic,token_hex,enabled,token_update_tally) VALUES($1,$2,$2,'device','com.apple.mgmt.test','magic','aa',true,1)`, id, channel); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(layerStatusSignerDER)
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_certificate_auth_associations(device_channel_id,certificate_sha256) VALUES($1,$2)`, channel, digest[:]); err != nil {
		t.Fatal(err)
	}
	return id
}

func TestFileVaultExclusionChecksOperatorScope(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	f := newStandingProfile(t)
	pool := f.h.ApplicationPool()
	operator, owner := layerSession(t, f.h, "operator"), layerSession(t, f.h, "owner")
	if _, err := pool.Exec(ctx, `UPDATE access_assignments SET limited=true,set_by_user_id=$2,set_at=now() WHERE user_id=$1`, operator.UserID, owner.UserID); err != nil {
		t.Fatal(err)
	}
	called := false
	exclude := func(actor auth.Session) error {
		_, err := NewAuthoring(pool, nil, nil).ExcludeFileVault(ctx, actor, f.enrolment.String(), "com.example.exclusion", "FileVault", "operator-exclusion", "", func(pgx.Tx, profiles.Delivery, bool) error {
			called = true
			return nil
		})
		return err
	}
	if err := exclude(operator); !errors.Is(err, profiles.ErrForbidden) || called {
		t.Fatalf("exclusion outside scope: callback=%v, err=%v", called, err)
	}
	var work bool
	if err := pool.QueryRow(ctx, `SELECT EXISTS(SELECT FROM mdm_layer_assignments WHERE enrolment_id=$1)
 OR EXISTS(SELECT FROM mdm_layer_triggers WHERE enrolment_id=$1)
 OR EXISTS(SELECT FROM mdm_enrolment_queue WHERE enrolment_id=$1)`, f.enrolment).Scan(&work); err != nil || work {
		t.Fatalf("work after refusal: %v, err=%v", work, err)
	}
	if err := exclude(layerSession(t, f.h, "operator")); err != nil || !called {
		t.Fatalf("exclusion inside scope: callback=%v, err=%v", called, err)
	}
}

func TestFileVaultExclusionCanonicalUserEnrollmentFence(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{"user-enrollment-device", "device"} {
		t.Run(mode, func(t *testing.T) {
			h := layerHarness(t)
			ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
			defer cancel()
			enrolment := layerEnrolment(t, h)
			owner := layerSession(t, h, "owner")
			if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES($1,8191)`, enrolment); err != nil {
				t.Fatal(err)
			}
			if _, err := h.AdminPool().Exec(ctx, `UPDATE mdm_enrolments SET enrolment_type=$2,supervised=true WHERE id=$1`, enrolment, mode); err != nil {
				t.Fatal(err)
			}
			var enrollment string
			if err := h.ApplicationPool().QueryRow(ctx, `SELECT enrollment FROM mdm_enrolment_validation_target WHERE enrolment_id=$1`, enrolment).Scan(&enrollment); err != nil {
				t.Fatal(err)
			}
			want := "supervised"
			if mode == "user-enrollment-device" {
				want = "user"
			}
			if enrollment != want {
				t.Fatalf("causal target=%q want=%q", enrollment, want)
			}
			validator, err := profiles.NewValidator(1 << 20)
			if err != nil {
				t.Fatal(err)
			}
			called := false
			authoring := NewAuthoring(h.ApplicationPool(), validator, nil)
			const excludeKey = "canonical-exclusion-key-"
			key := excludeKey + mode
			if mode == "device" {
				service, err := profiles.NewService(profiles.NewPostgresStore(h.ApplicationPool(), audit.NewPostgresAppender()), validator)
				if err != nil {
					t.Fatal(err)
				}
				service.SetLayerAdapter(authoring)
				req := profiles.FileVaultEditorSaveRequest{
					EnrolmentID: enrolment.String(), DisplayName: "Canonical exclusion",
					ProfileIdentifier: "com.example.canonical-exclusion", Payload: []byte(`{"mode":"exclude","location":"IT"}`),
				}
				saved, err := service.SaveFileVaultEditor(ctx, owner, req, key)
				if err != nil {
					t.Fatalf("permitted supervised Mac exclusion: %v", err)
				}
				var auditCount int
				if err := h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE event_type='mdm.profile.assignment-changed' AND actor_user_id=$1 AND subject_id=$2 AND data->>'state'='claim' AND (data->>'revision')::int=1`, owner.UserID, saved.Assignment.LayerAssignmentID).Scan(&auditCount); err != nil || auditCount != 1 {
					t.Fatalf("FileVault exclusion assignment audit count=%d err=%v, want 1", auditCount, err)
				}
				replay, err := service.SaveFileVaultEditor(ctx, owner, req, key)
				if err != nil || replay.Assignment.LayerAssignmentID != saved.Assignment.LayerAssignmentID || replay.Assignment.LayerRevision != saved.Assignment.LayerRevision || replay.Document.ID != saved.Document.ID {
					t.Fatalf("FileVault exclusion replay=(%#v, err=%v), want %#v", replay, err, saved)
				}
				if err := h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE event_type='mdm.profile.assignment-changed' AND subject_id=$1`, saved.Assignment.LayerAssignmentID).Scan(&auditCount); err != nil || auditCount != 1 {
					t.Fatalf("FileVault exclusion replay audit count=%d err=%v, want 1", auditCount, err)
				}
				return
			}
			_, err = authoring.ExcludeFileVault(ctx, owner, enrolment.String(), "com.example.canonical-exclusion", "Canonical exclusion", key, "", func(pgx.Tx, profiles.Delivery, bool) error {
				called = true
				return nil
			})
			if !errors.Is(err, profiles.ErrForbidden) || called {
				t.Errorf("UE-device exclusion: callback=%v err=%v; want forbidden without callback", called, err)
			}
			var assignments, revisions, triggers, documents, documentRevisions, commands, queue, audits int
			if err := h.ApplicationPool().QueryRow(ctx, `SELECT (SELECT count(*) FROM mdm_layer_assignments),(SELECT count(*) FROM mdm_layer_assignment_revisions),(SELECT count(*) FROM mdm_layer_triggers),(SELECT count(*) FROM mdm_profile_documents),(SELECT count(*) FROM mdm_profile_document_revisions),(SELECT count(*) FROM mdm_commands),(SELECT count(*) FROM mdm_enrolment_queue),(SELECT count(*) FROM audit_events)`).Scan(&assignments, &revisions, &triggers, &documents, &documentRevisions, &commands, &queue, &audits); err != nil {
				t.Fatal(err)
			}
			if assignments+revisions+triggers+documents+documentRevisions+commands+queue+audits != 0 {
				t.Fatalf("UE-device left authoring effects: assignment=%d receipt/revision=%d trigger=%d document=%d documentRevision=%d command=%d queue=%d audit=%d", assignments, revisions, triggers, documents, documentRevisions, commands, queue, audits)
			}
		})
	}
}

func TestLayerAuthoringReceiptsAndAuthority(t *testing.T) {
	t.Parallel()
	h := layerHarness(t)
	ctx := context.Background()
	operator := layerSession(t, h, "operator")
	auditor := layerSession(t, h, "auditor")
	enrolment := layerEnrolment(t, h)
	a := NewAuthoring(h.ApplicationPool(), nil, nil)
	input := AssignmentInput{SelectorKind: "device", EnrolmentID: enrolment, DisplayName: "Absent", AbsentKeys: []string{"opaque/profile/com.example.absent"}}
	if _, err := a.Create(ctx, auditor, input, "layer-create-auditor-key"); !errors.Is(err, ErrForbidden) {
		t.Fatalf("Auditor create: %v", err)
	}
	first, err := a.Create(ctx, operator, input, "layer-create-operator-key")
	if err != nil {
		t.Fatal(err)
	}
	again, err := a.Create(ctx, operator, input, "layer-create-operator-key")
	if err != nil || again != first {
		t.Fatalf("replay %#v %#v: %v", first, again, err)
	}
	changed := input
	changed.DisplayName = "Changed"
	if _, err := a.Create(ctx, operator, changed, "layer-create-operator-key"); !errors.Is(err, ErrConflict) {
		t.Fatalf("changed replay: %v", err)
	}
	if _, err := a.Revise(ctx, auditor, first.AssignmentID, RevisionInput{State: "retracted"}, "layer-retract-auditor-key"); !errors.Is(err, ErrForbidden) {
		t.Fatalf("Auditor retract: %v", err)
	}
	retracted, err := a.Revise(ctx, operator, first.AssignmentID, RevisionInput{State: "retracted"}, "layer-retract-operator-key")
	if err != nil || retracted.Revision != 2 {
		t.Fatalf("retract %#v: %v", retracted, err)
	}
	replay, err := a.Revise(ctx, operator, first.AssignmentID, RevisionInput{State: "retracted"}, "layer-retract-operator-key")
	if err != nil || replay != retracted {
		t.Fatalf("retract replay %#v: %v", replay, err)
	}
	var assignments, revisions, triggers int
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT (SELECT count(*) FROM mdm_layer_assignments),(SELECT count(*) FROM mdm_layer_assignment_revisions),(SELECT count(*) FROM mdm_layer_triggers)`).Scan(&assignments, &revisions, &triggers); err != nil {
		t.Fatal(err)
	}
	if assignments != 1 || revisions != 2 || triggers != 2 {
		t.Fatalf("effects %d/%d/%d", assignments, revisions, triggers)
	}
}

func TestLayerAuthoringGroupProfileIdentity(t *testing.T) {
	t.Parallel()
	h := layerHarness(t)
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	writer := layerSession(t, h, "admin")
	otherOperator := layerSession(t, h, "admin")
	group := layerGroup(t, h, writer)
	otherGroup := layerNamedGroup(t, h, writer, "Other layer group")
	validator, err := profiles.NewValidator(1 << 20)
	if err != nil {
		t.Fatal(err)
	}
	a := NewAuthoring(h.ApplicationPool(), validator, nil)
	for _, groupID := range []uuid.UUID{group, otherGroup} {
		if _, err := a.SetGroupPriority(ctx, writer, groupID, 10, "profile-identity-priority-"+groupID.String()); err != nil {
			t.Fatal(err)
		}
	}
	profile := func(t *testing.T, identifier string) []byte {
		t.Helper()
		raw, err := plist.Marshal(map[string]any{
			"PayloadType": "Configuration", "PayloadVersion": 1, "PayloadIdentifier": identifier, "PayloadUUID": uuid.NewString(),
			"PayloadContent": []any{map[string]any{"PayloadType": "com.apple.loginwindow", "PayloadVersion": 1,
				"PayloadIdentifier": identifier + ".login", "PayloadUUID": uuid.NewString(), "SHOWFULLNAME": true}},
		})
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	create := func(t *testing.T, groupID uuid.UUID, identifier string) AssignmentRevision {
		t.Helper()
		input := AssignmentInput{SelectorKind: "group", GroupID: groupID, DisplayName: "Profile", ProfileRaw: profile(t, identifier)}
		created, err := a.Create(ctx, writer, input, "profile-identity-create-"+uuid.NewString())
		if err != nil {
			t.Fatal(err)
		}
		return created
	}

	t.Run("revision", func(t *testing.T) {
		const identifier = "com.example.group-profile"
		first := create(t, group, identifier)
		other := create(t, group, "com.example.other-group-profile")
		create(t, otherGroup, identifier)
		claim := RevisionInput{State: "claim", ProfileRaw: profile(t, identifier)}
		if revised, err := a.Revise(ctx, writer, first.AssignmentID, claim, "profile-identity-self-revise"); err != nil || revised.Revision != 2 {
			t.Fatalf("revise own profile: %+v %v", revised, err)
		}

		before := layerAuthoringCounts(t, h)
		const key = "profile-identity-revise"
		if _, err := a.Revise(ctx, writer, other.AssignmentID, claim, key); !errors.Is(err, ErrConflict) {
			t.Fatalf("revise to an occupied group profile identity: %v; want conflict", err)
		}
		if after := layerAuthoringCounts(t, h); after != before {
			t.Fatalf("refused revision left effects: before=%v after=%v", before, after)
		}
		if _, err := a.Revise(ctx, writer, first.AssignmentID, RevisionInput{State: "retracted"}, "profile-identity-retract"); err != nil {
			t.Fatal(err)
		}
		if revised, err := a.Revise(ctx, writer, other.AssignmentID, claim, key); err != nil || revised.Revision != 2 || revised.State != "claim" {
			t.Fatalf("revise after retraction in the same group: %+v %v", revised, err)
		}
	})

	config := h.ApplicationPool().Config()
	if config.ConnConfig.RuntimeParams == nil {
		config.ConnConfig.RuntimeParams = make(map[string]string)
	}
	config.ConnConfig.RuntimeParams["default_transaction_isolation"] = "repeatable read"
	defaultRepeatable, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(defaultRepeatable.Close)
	var isolation string
	if err := defaultRepeatable.QueryRow(ctx, "SHOW default_transaction_isolation").Scan(&isolation); err != nil || isolation != "repeatable read" {
		t.Fatalf("pool default isolation = %q (%v), want repeatable read", isolation, err)
	}
	competingAuthor := NewAuthoring(defaultRepeatable, validator, nil)
	awaitIdentityConflict := func(t *testing.T, input AssignmentInput, label string, compete func() error) {
		t.Helper()
		tx, err := h.ApplicationPool().BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(context.Background()) }()
		if _, err := a.createTx(ctx, tx, nil, writer, input, "profile-identity-first-"+label); err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() { done <- compete() }()
		expandCycleAwaitWaiter(ctx, t, h, tx.Conn().PgConn().PID(), done, label)
		if err := tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
		if err := expandCycleReceive(ctx, t, done, label); !errors.Is(err, ErrConflict) {
			t.Fatalf("%s after preceding import committed under repeatable-read pool default: %v; want conflict", label, err)
		}
	}
	t.Run("concurrent import and revision", func(t *testing.T) {
		other := create(t, group, "com.example.before-revision")
		const identifier = "com.example.concurrent-group-profile"
		input := AssignmentInput{SelectorKind: "group", GroupID: group, DisplayName: "New profile", ProfileRaw: profile(t, identifier)}
		claim := RevisionInput{State: "claim", ProfileRaw: profile(t, identifier)}
		awaitIdentityConflict(t, input, "revision", func() error {
			_, err := competingAuthor.Revise(ctx, otherOperator, other.AssignmentID, claim, "profile-identity-concurrent-revise")
			return err
		})
	})
	t.Run("concurrent imports", func(t *testing.T) {
		const identifier = "com.example.concurrent-import"
		first := AssignmentInput{SelectorKind: "group", GroupID: group, DisplayName: "New profile", ProfileRaw: profile(t, identifier)}
		second := first
		second.ProfileRaw = profile(t, identifier)
		awaitIdentityConflict(t, first, "create", func() error {
			_, err := competingAuthor.Create(ctx, otherOperator, second, "profile-identity-concurrent-create")
			return err
		})
	})
}

func TestLayerAuthoringRefusesRawFileVaultBeforeReceiptReplay(t *testing.T) {
	t.Parallel()
	h := layerHarness(t)
	ctx := context.Background()
	writer := layerSession(t, h, "admin")
	enrolment := layerEnrolment(t, h)
	validator, err := profiles.NewValidator(1 << 20)
	if err != nil {
		t.Fatal(err)
	}
	a := NewAuthoring(h.ApplicationPool(), validator, nil)
	base, err := a.Create(ctx, writer, AssignmentInput{SelectorKind: "device", EnrolmentID: enrolment, DisplayName: "Base", AbsentKeys: []string{"opaque/profile/com.example.base"}}, "filevault-layer-base-key")
	if err != nil {
		t.Fatal(err)
	}
	actor := uuid.MustParse(writer.UserID)
	for _, payloadType := range []string{"com.apple.security.FDERecoveryKeyEscrow", "com.apple.security.FDERecoveryRedirect", "com.apple.MCX.FileVault2"} {
		t.Run(payloadType, func(t *testing.T) {
			validRaw := layerProfileXML(t, "com.apple.loginwindow")
			refusedRaw := layerProfileXML(t, payloadType)
			createKey := "filevault-create-" + payloadType
			validCreate := AssignmentInput{SelectorKind: "device", EnrolmentID: enrolment, DisplayName: "Profile", ProfileRaw: validRaw}
			created, err := a.Create(ctx, writer, validCreate, createKey)
			if err != nil {
				t.Fatal(err)
			}
			refusedCreate := validCreate
			refusedCreate.ProfileRaw = refusedRaw
			_, fingerprint, err := mutationDigests("assignment-create", createKey, actor, refusedCreate)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := h.MigrationPool().Exec(ctx, `UPDATE mdm_layer_assignment_revisions SET request_fingerprint=$1 WHERE assignment_id=$2 AND revision=1`, fingerprint[:], created.AssignmentID); err != nil {
				t.Fatal(err)
			}
			before := layerAuthoringCounts(t, h)
			if _, err := a.Create(ctx, writer, refusedCreate, createKey); !errors.Is(err, ErrInvalid) {
				t.Fatalf("create receipt replay for %s: %v", payloadType, err)
			}
			if got := layerAuthoringCounts(t, h); got != before {
				t.Fatalf("create replay changed rows: before=%v after=%v", before, got)
			}
			if _, err := a.Create(ctx, writer, refusedCreate, createKey+"-new"); !errors.Is(err, ErrInvalid) {
				t.Fatalf("new create for %s: %v", payloadType, err)
			}
			if got := layerAuthoringCounts(t, h); got != before {
				t.Fatalf("create changed rows: before=%v after=%v", before, got)
			}

			reviseKey := "filevault-revise-" + payloadType
			validRevision := RevisionInput{State: "claim", ProfileRaw: layerProfileXML(t, "com.apple.loginwindow")}
			if _, err := a.Revise(ctx, writer, base.AssignmentID, validRevision, reviseKey); err != nil {
				t.Fatal(err)
			}
			refusedRevision := validRevision
			refusedRevision.ProfileRaw = refusedRaw
			_, fingerprint, err = mutationDigests("assignment-revise", reviseKey, actor, struct {
				ID    uuid.UUID
				Input RevisionInput
			}{base.AssignmentID, refusedRevision})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := h.MigrationPool().Exec(ctx, `UPDATE mdm_layer_assignment_revisions SET request_fingerprint=$1 WHERE assignment_id=$2 AND idempotency_digest=$3`, fingerprint[:], base.AssignmentID, revisionDigest(t, reviseKey, actor, base.AssignmentID, validRevision)); err != nil {
				t.Fatal(err)
			}
			before = layerAuthoringCounts(t, h)
			if _, err := a.Revise(ctx, writer, base.AssignmentID, refusedRevision, reviseKey); !errors.Is(err, ErrInvalid) {
				t.Fatalf("revision receipt replay for %s: %v", payloadType, err)
			}
			if got := layerAuthoringCounts(t, h); got != before {
				t.Fatalf("revision replay changed rows: before=%v after=%v", before, got)
			}
			if _, err := a.Revise(ctx, writer, base.AssignmentID, refusedRevision, reviseKey+"-new"); !errors.Is(err, ErrInvalid) {
				t.Fatalf("new revision for %s: %v", payloadType, err)
			}
			if got := layerAuthoringCounts(t, h); got != before {
				t.Fatalf("revision changed rows: before=%v after=%v", before, got)
			}
		})
	}
}

func layerProfileXML(t *testing.T, payloadType string) []byte {
	t.Helper()
	identifier := "com.example.layer-filevault." + uuid.NewString()
	raw, err := plist.Marshal(map[string]any{
		"PayloadType": "Configuration", "PayloadVersion": 1, "PayloadIdentifier": identifier, "PayloadUUID": uuid.NewString(),
		"PayloadContent": []any{map[string]any{"PayloadType": payloadType, "PayloadVersion": 1, "PayloadIdentifier": identifier + ".child", "PayloadUUID": uuid.NewString()}},
	})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func layerAuthoringCounts(t *testing.T, h *testdb.Harness) [8]int {
	t.Helper()
	var counts [8]int
	if err := h.ApplicationPool().QueryRow(context.Background(), `SELECT (SELECT count(*) FROM mdm_profiles), (SELECT count(*) FROM mdm_layer_assignments), (SELECT count(*) FROM mdm_layer_assignment_revisions), (SELECT count(*) FROM mdm_layer_triggers), (SELECT count(*) FROM mdm_profile_documents), (SELECT count(*) FROM mdm_profile_document_revisions), (SELECT count(*) FROM mdm_commands), (SELECT count(*) FROM mdm_enrolment_queue)`).Scan(&counts[0], &counts[1], &counts[2], &counts[3], &counts[4], &counts[5], &counts[6], &counts[7]); err != nil {
		t.Fatal(err)
	}
	return counts
}

func revisionDigest(t *testing.T, key string, actor, id uuid.UUID, input RevisionInput) []byte {
	t.Helper()
	digest, _, err := mutationDigests("assignment-revise", key, actor, struct {
		ID    uuid.UUID
		Input RevisionInput
	}{id, input})
	if err != nil {
		t.Fatal(err)
	}
	return digest[:]
}

func TestLayerAuthoringRefusesReservedOpaqueRetraction(t *testing.T) {
	t.Parallel()
	h := layerHarness(t)
	ctx := context.Background()
	operator := layerSession(t, h, "operator")
	enrolment := layerEnrolment(t, h)
	a := NewAuthoring(h.ApplicationPool(), nil, nil)
	_, err := a.Create(ctx, operator, AssignmentInput{SelectorKind: "device", EnrolmentID: enrolment, DisplayName: "Reserved", AbsentKeys: []string{"opaque/profile/app.brewmdm.enrollment"}}, "layer-reserved-create-key")
	if !errors.Is(err, ErrInvalid) {
		t.Fatalf("reserved claim: %v", err)
	}
	group := layerGroup(t, h, operator)
	if _, err := a.SetGroupPriority(ctx, operator, group, 10, "reserved-priority-key"); err != nil {
		t.Fatal(err)
	}
	// Model a historical row that predates the API reservation. Retraction
	// would otherwise uncover another claimant for the enrollment identity.
	assignmentID, profileID := uuid.New(), uuid.New()
	profileUUID := uuid.New()
	digest := sha256.Sum256([]byte("historical reserved profile"))
	if _, err := h.MigrationPool().Exec(ctx, `INSERT INTO mdm_profiles(id,profile_identifier,profile_uuid,display_name,raw_profile,raw_sha256,payload_types,source)
VALUES($1,'app.brewmdm.enrollment',$2,'Reserved',$3,$4,ARRAY['com.apple.test'],'raw_upload')`, profileID, profileUUID, []byte("historical reserved profile"), digest[:]); err != nil {
		t.Fatal(err)
	}
	tx, err := h.MigrationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `INSERT INTO mdm_layer_assignments(id,authoring_kind,selector_kind,group_id,display_name,current_revision,created_by_user_id,created_at)
VALUES($1,'profile','group',$2,'Reserved',1,$3,clock_timestamp())`, assignmentID, group, operator.UserID); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO mdm_layer_assignment_revisions(assignment_id,revision,state,profile_id,actor_user_id,actor_session_id,idempotency_digest,request_fingerprint,created_at)
VALUES($1,1,'claim',$2,$3,$4,$5,$6,clock_timestamp())`, assignmentID, profileID, operator.UserID, operator.ID, digest[:], digest[:]); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Revise(ctx, operator, assignmentID, RevisionInput{State: "retracted"}, "reserved-retract-key"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("reserved historical retraction: %v", err)
	}
	var count int
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_layer_assignment_revisions WHERE assignment_id=$1`, assignmentID).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatalf("reserved revisions = %d", count)
	}
}

func layerGroup(t *testing.T, h *testdb.Harness, owner auth.Session) uuid.UUID {
	t.Helper()
	return layerNamedGroup(t, h, owner, "Layer group")
}

func layerNamedGroup(t *testing.T, h *testdb.Harness, owner auth.Session, name string) uuid.UUID {
	t.Helper()
	ctx := context.Background()
	id := uuid.New()
	digest := sha256.Sum256([]byte("empty group"))
	tx, err := h.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `INSERT INTO device_groups(id,name,current_revision,created_by_user_id,created_at,updated_at) VALUES($1,$2,0,$3,clock_timestamp(),clock_timestamp())`, id, name, owner.UserID); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO device_group_revisions(group_id,revision,name_snapshot,membership_digest,created_by_user_id,created_at) VALUES($1,1,$2,$3,$4,clock_timestamp())`, id, name, digest[:], owner.UserID); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `UPDATE device_groups SET current_revision=1 WHERE id=$1`, id); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	return id
}

// Layer authoring is routine (#1550): the refused session below has idled
// out; an hour-old proof alone would not refuse it.
func TestLayerPriorityFreshAuthorityAndReplay(t *testing.T) {
	t.Parallel()
	h := layerHarness(t)
	ctx := context.Background()
	admin := layerSession(t, h, "admin")
	operator := layerSession(t, h, "operator")
	auditor := layerSession(t, h, "auditor")
	group := layerGroup(t, h, admin)
	a := NewAuthoring(h.ApplicationPool(), nil, nil)
	if _, err := a.SetGroupPriority(ctx, auditor, group, 20, "priority-auditor-key"); !errors.Is(err, ErrForbidden) {
		t.Fatalf("Auditor: %v", err)
	}
	first, err := a.SetGroupPriority(ctx, operator, group, 20, "priority-operator-key")
	if err != nil || first.PriorityRevision != 1 {
		t.Fatalf("first %#v: %v", first, err)
	}
	again, err := a.SetGroupPriority(ctx, operator, group, 20, "priority-operator-key")
	if err != nil || again != first {
		t.Fatalf("replay %#v: %v", again, err)
	}
	if _, err := a.SetGroupPriority(ctx, operator, group, 21, "priority-operator-key"); !errors.Is(err, ErrConflict) {
		t.Fatalf("changed key: %v", err)
	}
	if _, err := h.MigrationPool().Exec(ctx, `UPDATE sessions SET fresh_at=clock_timestamp()-interval '1 hour', idle_expires_at=clock_timestamp()-interval '1 second' WHERE id=$1`, operator.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := a.SetGroupPriority(ctx, operator, group, 30, "priority-stale-key"); !errors.Is(err, ErrForbidden) {
		t.Fatalf("stale: %v", err)
	}
	var rows int
	var priority int
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT priority,(SELECT count(*) FROM mdm_layer_group_priority_revisions) FROM mdm_layer_group_priorities WHERE group_id=$1`, group).Scan(&priority, &rows); err != nil {
		t.Fatal(err)
	}
	if priority != 20 || rows != 1 {
		t.Fatalf("priority %d rows %d", priority, rows)
	}
}

// Composer pause is routine (#1550): the refused resume below comes from an
// idled-out session, not from the age of its proof alone.
func TestComposerPauseFreshAuthorityAndDeliveryIndependence(t *testing.T) {
	t.Parallel()
	h := layerHarness(t)
	ctx := context.Background()
	operator := layerSession(t, h, "operator")
	auditor := layerSession(t, h, "auditor")
	c := &Composer{pool: h.ApplicationPool()}
	if _, err := c.SetPaused(ctx, auditor, true, "review", "pause-auditor-key"); !errors.Is(err, ErrForbidden) {
		t.Fatalf("Auditor pause: %v", err)
	}
	if _, err := c.SetPaused(ctx, operator, true, "", "pause-missing-reason-key"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("missing reason: %v", err)
	}
	paused, err := c.SetPaused(ctx, operator, true, "review", "pause-operator-key")
	if err != nil || !paused.Paused || paused.Reason != "review" {
		t.Fatalf("pause %#v: %v", paused, err)
	}
	repeated, err := c.SetPaused(ctx, operator, true, "review", "pause-operator-key")
	if err != nil || repeated != paused {
		t.Fatalf("pause repeat %#v: %v", repeated, err)
	}
	if _, err := h.MigrationPool().Exec(ctx, `UPDATE sessions SET fresh_at=clock_timestamp()-interval '1 hour', idle_expires_at=clock_timestamp()-interval '1 second' WHERE id=$1`, operator.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := c.SetPaused(ctx, operator, false, "", "resume-stale-key"); !errors.Is(err, ErrForbidden) {
		t.Fatalf("stale resume: %v", err)
	}
	fresh := layerSession(t, h, "operator")
	resumed, err := c.SetPaused(ctx, fresh, false, "", "resume-fresh-key")
	if err != nil || resumed.Paused {
		t.Fatalf("resume %#v: %v", resumed, err)
	}
	if _, err := h.MigrationPool().Exec(ctx, `UPDATE sessions SET fresh_at=clock_timestamp(), idle_expires_at=LEAST(absolute_expires_at, clock_timestamp()+interval '1 hour') WHERE id=$1`, operator.ID); err != nil {
		t.Fatal(err)
	}
	replayed, err := c.SetPaused(ctx, operator, true, "review", "pause-operator-key")
	if err != nil || replayed != paused {
		t.Fatalf("delayed pause replay %#v, want %#v: %v", replayed, paused, err)
	}
	current, err := c.GetControl(ctx, fresh)
	if err != nil || current != resumed {
		t.Fatalf("control after delayed replay %#v, want %#v: %v", current, resumed, err)
	}
	if _, err := c.SetPaused(ctx, operator, true, "different", "pause-operator-key"); !errors.Is(err, ErrConflict) {
		t.Fatalf("changed request under old key: %v", err)
	}
	var count int
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE event_type IN ('mdm.layer.composer-paused','mdm.layer.composer-resumed')`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 2 {
		t.Fatalf("control audit count %d", count)
	}
}

func TestLayerAbsentKeysRejectNoncanonicalAndUnownedNamespaces(t *testing.T) {
	t.Parallel()
	h := layerHarness(t)
	ctx := context.Background()
	operator := layerSession(t, h, "operator")
	enrolment := layerEnrolment(t, h)
	a := NewAuthoring(h.ApplicationPool(), nil, nil)
	for _, tc := range []struct{ name, key string }{
		{"native declaration", "opaque/declaration/com.example.item"},
		{"encoded reserved prefix", "opaque/profile/%61pp.brewmdm.enrollment"},
		{"encoded separator", "opaque/profile/com.example%2Fitem"},
		{"double encoded", "opaque/profile/com.example%252Fitem"},
		{"reserved profile", "opaque/profile/com.brewmdm.profile.internal"},
		{"patcher profile", "opaque/profile/com.brewmdm.third-party-patcher.preferences"},
		{"agent trust profile", "opaque/profile/app.brewmdm.agent-trust"},
		{"agent trust profile in another case", "opaque/profile/App.BrewMDM.Agent-Trust"},
		{"future semantic namespace", "restrictions/AllowExample"},
		{"unknown namespace", "unknown/com.example.item"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var before int
			if err := h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_layer_assignment_revisions`).Scan(&before); err != nil {
				t.Fatal(err)
			}
			_, err := a.Create(ctx, operator, AssignmentInput{SelectorKind: "device", EnrolmentID: enrolment, DisplayName: "Absent", AbsentKeys: []string{tc.key}}, "absent-invalid-"+tc.name+"-key")
			if !errors.Is(err, ErrInvalid) {
				t.Fatalf("key %q accepted: %v", tc.key, err)
			}
			var count int
			if err := h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_layer_assignment_revisions`).Scan(&count); err != nil || count != before {
				t.Fatalf("revisions stored before=%d after=%d: %v", before, count, err)
			}
		})
	}
}

func TestLayerHistoricalReservedAbsentKeyCannotBeRetracted(t *testing.T) {
	t.Parallel()
	h := layerHarness(t)
	ctx := context.Background()
	operator := layerSession(t, h, "operator")
	enrolment := layerEnrolment(t, h)
	a := NewAuthoring(h.ApplicationPool(), nil, nil)
	first, err := a.Create(ctx, operator, AssignmentInput{
		SelectorKind: "device", EnrolmentID: enrolment, DisplayName: "Historical absent",
		AbsentKeys: []string{"opaque/profile/com.example.old"},
	}, "historical-absent-create-key")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.MigrationPool().Exec(ctx, `UPDATE mdm_layer_assignment_revisions SET absent_keys=ARRAY['opaque/profile/com.brewmdm.profile.internal']::text[] WHERE assignment_id=$1 AND revision=1`, first.AssignmentID); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Revise(ctx, operator, first.AssignmentID, RevisionInput{State: "retracted"}, "historical-absent-retract-key"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("historical reserved absent key retract: %v", err)
	}
	var revision int64
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT current_revision FROM mdm_layer_assignments WHERE id=$1`, first.AssignmentID).Scan(&revision); err != nil || revision != 1 {
		t.Fatalf("current revision=%d err=%v", revision, err)
	}
}

func TestLayerEncodedHistoricalReservedAbsentKeyCannotBeRevised(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, selector string
		mixed          bool
	}{
		{"device tombstone", "device", false},
		{"group tombstone", "group", false},
		{"device mixed profile", "device", true},
		{"group mixed profile", "group", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := layerHarness(t)
			ctx := context.Background()
			writer := layerSession(t, h, "admin")
			validator, err := profiles.NewValidator(1 << 20)
			if err != nil {
				t.Fatal(err)
			}
			a := NewAuthoring(h.ApplicationPool(), validator, nil)
			input := AssignmentInput{SelectorKind: tc.selector, DisplayName: "Historical encoded absent"}
			if tc.selector == "device" {
				input.EnrolmentID = layerEnrolment(t, h)
			} else {
				input.GroupID = layerGroup(t, h, writer)
				if _, err := a.SetGroupPriority(ctx, writer, input.GroupID, 10, "historical-encoded-priority"); err != nil {
					t.Fatal(err)
				}
			}
			if tc.mixed {
				input.ProfileRaw = q4Profile()
			} else {
				input.AbsentKeys = []string{"opaque/profile/com.example.old"}
			}
			first, err := a.Create(ctx, writer, input, "historical-encoded-create")
			if err != nil {
				t.Fatal(err)
			}
			keys := []string{"opaque/profile/%61pp.brewmdm.enrollment"}
			if tc.mixed {
				keys = append([]string{"opaque/profile/com.example.other"}, keys...)
			}
			if _, err := h.MigrationPool().Exec(ctx, `UPDATE mdm_layer_assignment_revisions SET absent_keys=$2 WHERE assignment_id=$1 AND revision=1`, first.AssignmentID, keys); err != nil {
				t.Fatal(err)
			}
			before := q4RowSnapshot(t, h, first.AssignmentID.String())
			for _, attempt := range []struct {
				name  string
				input RevisionInput
			}{
				{"retract", RevisionInput{State: "retracted"}},
				{"replacement profile", RevisionInput{State: "claim", ProfileRaw: q4Profile()}},
				{"replacement tombstone", RevisionInput{State: "claim", AbsentKeys: []string{"opaque/profile/com.example.replacement"}}},
			} {
				if _, err := a.Revise(ctx, writer, first.AssignmentID, attempt.input, "historical-encoded-"+attempt.name); !errors.Is(err, ErrInvalid) {
					t.Fatalf("%s accepted: %v", attempt.name, err)
				}
				if after := q4RowSnapshot(t, h, first.AssignmentID.String()); after != before {
					t.Fatalf("%s changed rows: before=%+v after=%+v", attempt.name, before, after)
				}
			}
		})
	}
}

func TestLayerBenignHistoricalAbsentKeyCanBeRetracted(t *testing.T) {
	t.Parallel()
	h := layerHarness(t)
	ctx := context.Background()
	operator := layerSession(t, h, "operator")
	a := NewAuthoring(h.ApplicationPool(), nil, nil)
	first, err := a.Create(ctx, operator, AssignmentInput{SelectorKind: "device", EnrolmentID: layerEnrolment(t, h), DisplayName: "Benign absent", AbsentKeys: []string{"opaque/profile/com.example.old"}}, "benign-historical-create")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.Revise(ctx, operator, first.AssignmentID, RevisionInput{State: "retracted"}, "benign-historical-retract"); err != nil {
		t.Fatalf("benign historical claim refused: %v", err)
	}
}

func TestLayerDocumentReferenceChecksHistoricalProfileReservation(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, identifier, payloadType string
		foreign                       bool
		wantInvalid                   bool
	}{
		{"MDM payload", "com.example.layer-editor", "com.apple.mdm", false, true},
		{"SCEP payload", "com.example.layer-editor", "com.apple.security.scep", false, true},
		{"reserved actual identifier", "app.brewmdm.enrollment", "com.apple.test", false, true},
		{"legitimate PPPC", "", "", false, false},
		{"other enrolment", "", "", true, true},
	} {
		for _, operation := range []string{"create", "revise"} {
			t.Run(tc.name+"/"+operation, func(t *testing.T) {
				h := layerHarness(t)
				ctx := context.Background()
				operator := layerSession(t, h, "operator")
				enrolment := layerEnrolment(t, h)
				if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES($1,8191)`, enrolment); err != nil {
					t.Fatal(err)
				}
				validator, err := profiles.NewValidator(1 << 20)
				if err != nil {
					t.Fatal(err)
				}
				service, err := profiles.NewService(profiles.NewPostgresStore(h.ApplicationPool(), nil), validator)
				if err != nil {
					t.Fatal(err)
				}
				a := NewAuthoring(h.ApplicationPool(), validator, nil)
				service.SetLayerAdapter(a)
				request := profiles.PPPCEditorSaveRequest{EnrolmentID: enrolment.String(), DisplayName: "Privacy", ProfileIdentifier: "com.example.layer-editor", Payload: []byte(`{"Services":{"AddressBook":[{"Identifier":"com.example.app","IdentifierType":"bundleID","CodeRequirement":"identifier com.example.app","Authorization":"Allow"}]}}`)}
				document, err := service.SavePPPCEditor(ctx, operator, request, "document-historical-seed")
				if err != nil {
					t.Fatal(err)
				}
				ownerID := uuid.MustParse(document.Assignment.LayerAssignmentID)
				if _, err := a.Revise(ctx, operator, ownerID, RevisionInput{State: "retracted"}, "document-owner-retract"); err != nil {
					t.Fatal(err)
				}
				if tc.identifier != "" {
					profileUUID := uuid.New()
					payloadUUID := uuid.New()
					raw, err := plist.Marshal(map[string]any{
						"PayloadType": "Configuration", "PayloadVersion": 1, "PayloadIdentifier": tc.identifier, "PayloadUUID": profileUUID.String(),
						"PayloadContent": []any{map[string]any{"PayloadType": tc.payloadType, "PayloadVersion": 1, "PayloadIdentifier": tc.identifier + ".child", "PayloadUUID": payloadUUID.String()}},
					})
					if err != nil {
						t.Fatal(err)
					}
					digest := sha256.Sum256(raw)
					if _, err := h.MigrationPool().Exec(ctx, `UPDATE mdm_profiles SET profile_identifier=$2,profile_uuid=$3,raw_profile=$4,raw_sha256=$5,payload_types=ARRAY[$6]::text[] WHERE id=$1`, document.Document.ProfileID, tc.identifier, profileUUID, raw, digest[:], tc.payloadType); err != nil {
						t.Fatal(err)
					}
				}
				target := enrolment
				if tc.foreign {
					target = layerEnrolment(t, h)
				}
				var base AssignmentRevision
				if operation == "revise" {
					base, err = a.Create(ctx, operator, AssignmentInput{SelectorKind: "device", EnrolmentID: target, DisplayName: "Base", AbsentKeys: []string{"opaque/profile/com.example.base"}}, "document-revise-base")
					if err != nil {
						t.Fatal(err)
					}
				}
				before := layerAuthoringCounts(t, h)
				ownerBefore := q4RowSnapshot(t, h, ownerID.String())
				var baseBefore q4Snapshot
				if operation == "revise" {
					baseBefore = q4RowSnapshot(t, h, base.AssignmentID.String())
				}
				if operation == "create" {
					_, err = a.Create(ctx, operator, AssignmentInput{SelectorKind: "device", EnrolmentID: target, DisplayName: "Document claim", ProfileDocumentID: uuid.MustParse(document.Document.ID)}, "document-reference-create")
				} else {
					_, err = a.Revise(ctx, operator, base.AssignmentID, RevisionInput{State: "claim", ProfileDocumentID: uuid.MustParse(document.Document.ID)}, "document-reference-revise")
				}
				if !tc.wantInvalid {
					if err != nil {
						t.Fatalf("legitimate document refused: %v", err)
					}
					return
				}
				if tc.foreign {
					if !errors.Is(err, ErrNotFound) {
						t.Fatalf("foreign document = %v", err)
					}
				} else if !errors.Is(err, ErrInvalid) {
					t.Fatalf("reserved document accepted: %v", err)
				}
				if after := layerAuthoringCounts(t, h); after != before {
					t.Fatalf("refusal changed rows: before=%v after=%v", before, after)
				}
				if after := q4RowSnapshot(t, h, ownerID.String()); after != ownerBefore {
					t.Fatalf("refusal changed document owner: before=%+v after=%+v", ownerBefore, after)
				}
				if operation == "revise" {
					if after := q4RowSnapshot(t, h, base.AssignmentID.String()); after != baseBefore {
						t.Fatalf("refusal changed target: before=%+v after=%+v", baseBefore, after)
					}
				}
			})
		}
	}
}

func TestLayeringFlagOffGuard(t *testing.T) {
	t.Parallel()
	h := layerHarness(t)
	ctx := context.Background()
	if err := RequireLayeringSafeToDisable(ctx, h.ApplicationPool()); err != nil {
		t.Fatal(err)
	}
	enrolment := layerEnrolment(t, h)
	digest := sha256.Sum256([]byte("route"))
	assignment := uuid.New()
	if _, err := h.MigrationPool().Exec(ctx, `INSERT INTO mdm_profile_assignments(id,enrolment_id,profile_identifier,desired_present,desired_route,route_reason,route_input_digest,generation,transition_state,owner,layer_generation)
VALUES($1,$2,'com.example.flag-off',false,'imperative','imperative_capability_unavailable',$3,1,'absent','layer',1)`, assignment, enrolment, digest[:]); err != nil {
		t.Fatal(err)
	}
	if err := RequireLayeringSafeToDisable(ctx, h.ApplicationPool()); err != nil {
		t.Fatalf("absent row: %v", err)
	}
	if _, err := h.MigrationPool().Exec(ctx, `UPDATE mdm_profile_assignments SET transition_state='failed' WHERE id=$1`, assignment); err != nil {
		t.Fatal(err)
	}
	if err := RequireLayeringSafeToDisable(ctx, h.ApplicationPool()); !errors.Is(err, ErrLayeringActive) {
		t.Fatalf("active row: %v", err)
	}
}

func TestLayerDeviceClaimRefusesActiveDirectRow(t *testing.T) {
	t.Parallel()
	h := layerHarness(t)
	ctx := context.Background()
	operator := layerSession(t, h, "operator")
	enrolment := layerEnrolment(t, h)
	digest := sha256.Sum256([]byte("route"))
	if _, err := h.MigrationPool().Exec(ctx, `INSERT INTO mdm_profile_assignments(id,enrolment_id,profile_identifier,desired_present,desired_route,route_reason,route_input_digest,generation,transition_state)
VALUES($1,$2,'com.example.same',false,'imperative','imperative_capability_unavailable',$3,1,'failed')`, uuid.New(), enrolment, digest[:]); err != nil {
		t.Fatal(err)
	}
	a := NewAuthoring(h.ApplicationPool(), nil, nil)
	_, err := a.Create(ctx, operator, AssignmentInput{SelectorKind: "device", EnrolmentID: enrolment, DisplayName: "Absent", AbsentKeys: []string{"opaque/profile/com.example.same"}}, "direct-row-collision-key")
	if !errors.Is(err, ErrConflict) {
		t.Fatalf("active direct row: %v", err)
	}
	var assignments int
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_layer_assignments`).Scan(&assignments); err != nil {
		t.Fatal(err)
	}
	if assignments != 0 {
		t.Fatalf("layer assignments = %d", assignments)
	}
}

func TestLayerDeviceClaimRefusesDirectRowInMultipleAbsentKeys(t *testing.T) {
	t.Parallel()
	h := layerHarness(t)
	ctx := context.Background()
	operator := layerSession(t, h, "operator")
	enrolment := layerEnrolment(t, h)
	digest := sha256.Sum256([]byte("route"))
	if _, err := h.MigrationPool().Exec(ctx, `INSERT INTO mdm_profile_assignments(id,enrolment_id,profile_identifier,desired_present,desired_route,route_reason,route_input_digest,generation,transition_state)
VALUES($1,$2,'com.example.same',false,'imperative','imperative_capability_unavailable',$3,1,'failed')`, uuid.New(), enrolment, digest[:]); err != nil {
		t.Fatal(err)
	}
	a := NewAuthoring(h.ApplicationPool(), nil, nil)
	_, err := a.Create(ctx, operator, AssignmentInput{SelectorKind: "device", EnrolmentID: enrolment, DisplayName: "Absent", AbsentKeys: []string{"opaque/profile/com.example.other", "opaque/profile/com.example.same"}}, "direct-multiple-absent-key")
	if !errors.Is(err, ErrConflict) {
		t.Fatalf("active direct row in multiple absent keys: %v", err)
	}
}

func TestLayerDeviceClaimRefusesDirectRowPendingWork(t *testing.T) {
	t.Parallel()
	for _, state := range []string{"blocking_predecessor", "queued", "in_flight"} {
		t.Run(state, func(t *testing.T) {
			h := layerHarness(t)
			ctx := context.Background()
			operator := layerSession(t, h, "operator")
			enrolment := layerEnrolment(t, h)
			assignment, command, queue := uuid.New(), uuid.New(), uuid.New()
			digest := sha256.Sum256([]byte("route"))
			if _, err := h.MigrationPool().Exec(ctx, `INSERT INTO mdm_profile_assignments(id,enrolment_id,profile_identifier,desired_present,desired_route,route_reason,route_input_digest,generation,transition_state)
VALUES($1,$2,'com.example.pending',false,'imperative','imperative_capability_unavailable',$3,1,'absent')`, assignment, enrolment, digest[:]); err != nil {
				t.Fatal(err)
			}
			if _, err := h.MigrationPool().Exec(ctx, `INSERT INTO mdm_commands(id,command_uuid,request_type,raw_payload,expires_at) VALUES($1,$2,'InstallProfile',$3,clock_timestamp()+interval '1 hour')`, command, uuid.NewString(), []byte("command")); err != nil {
				t.Fatal(err)
			}
			queueState := state
			if state == "blocking_predecessor" {
				queueState = "acknowledged"
			}
			if _, err := h.MigrationPool().Exec(ctx, `INSERT INTO mdm_enrolment_queue(id,enrolment_id,command_id,queue_position,state) VALUES($1,$2,$3,1,$4)`, queue, enrolment, command, queueState); err != nil {
				t.Fatal(err)
			}
			if state == "blocking_predecessor" {
				if _, err := h.MigrationPool().Exec(ctx, `UPDATE mdm_profile_assignments SET blocking_predecessor_queue_id=$2 WHERE id=$1`, assignment, queue); err != nil {
					t.Fatal(err)
				}
			} else {
				action := uuid.New()
				if _, err := h.MigrationPool().Exec(ctx, `INSERT INTO mdm_profile_route_actions(id,assignment_id,generation,action,state) VALUES($1,$2,1,'install','pending')`, action, assignment); err != nil {
					t.Fatal(err)
				}
				if _, err := h.MigrationPool().Exec(ctx, `INSERT INTO mdm_profile_command_ownership(queue_id,assignment_id,generation,action_id,command_uuid) VALUES($1,$2,1,$3,$4)`, queue, assignment, action, uuid.NewString()); err != nil {
					t.Fatal(err)
				}
			}
			a := NewAuthoring(h.ApplicationPool(), nil, nil)
			_, err := a.Create(ctx, operator, AssignmentInput{SelectorKind: "device", EnrolmentID: enrolment, DisplayName: "Absent", AbsentKeys: []string{"opaque/profile/com.example.pending"}}, "direct-pending-"+state+"-key")
			if !errors.Is(err, ErrConflict) {
				t.Fatalf("direct row pending %s: %v", state, err)
			}
			var count int
			if err := h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_layer_assignments`).Scan(&count); err != nil || count != 0 {
				t.Fatalf("layer assignments = %d: %v", count, err)
			}
		})
	}
}

func TestLayerDeviceClaimAllowsTerminalAbsentDirectRow(t *testing.T) {
	t.Parallel()
	h := layerHarness(t)
	ctx := context.Background()
	operator := layerSession(t, h, "operator")
	enrolment := layerEnrolment(t, h)
	digest := sha256.Sum256([]byte("route"))
	if _, err := h.MigrationPool().Exec(ctx, `INSERT INTO mdm_profile_assignments(id,enrolment_id,profile_identifier,desired_present,desired_route,route_reason,route_input_digest,generation,transition_state)
VALUES($1,$2,'com.example.terminal',false,'imperative','imperative_capability_unavailable',$3,1,'absent')`, uuid.New(), enrolment, digest[:]); err != nil {
		t.Fatal(err)
	}
	a := NewAuthoring(h.ApplicationPool(), nil, nil)
	if _, err := a.Create(ctx, operator, AssignmentInput{SelectorKind: "device", EnrolmentID: enrolment, DisplayName: "Absent", AbsentKeys: []string{"opaque/profile/com.example.terminal"}}, "direct-terminal-row-key"); err != nil {
		t.Fatalf("terminal direct row refused: %v", err)
	}
}

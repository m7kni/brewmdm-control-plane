package profiles

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"io/fs"
	"os"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/micromdm/plist"
)

func TestPersistedUEDeviceTargetRefusesForbiddenProfileBeforeEffects(t *testing.T) {
	t.Parallel()
	h := startProfileSchema(t)
	ctx := context.Background()
	session := seedProfileOwner(ctx, t, h)
	id := seedProfileDeliveryTarget(ctx, t, h)
	if _, err := h.ApplicationPool().Exec(ctx, `UPDATE mdm_devices SET platform='ios',model_family='iPhone',operating_system='iOS',os_version='18.0' WHERE device_channel_id=(SELECT device_channel_id FROM mdm_enrolments WHERE id=$1)`, id); err != nil {
		t.Fatal(err)
	}
	// SetupAssistant is supervised-only. Record that independent fact for the
	// positive ordinary-device witness; device enrollment does not imply it.
	if _, err := h.ApplicationPool().Exec(ctx, `UPDATE mdm_enrolments SET supervised=true WHERE id=$1`, id); err != nil {
		t.Fatal(err)
	}
	raw, err := plist.Marshal(map[string]any{"PayloadType": "Configuration", "PayloadVersion": 1, "PayloadIdentifier": "com.example.ue-proof", "PayloadUUID": uuid.NewString(), "PayloadContent": []any{map[string]any{"PayloadType": "com.apple.SetupAssistant.managed", "PayloadVersion": 1, "PayloadIdentifier": "com.example.ue-proof.setup", "PayloadUUID": uuid.NewString()}}})
	if err != nil {
		t.Fatal(err)
	}
	service, err := NewService(NewPostgresStore(h.ApplicationPool(), audit.NewPostgresAppender()), fixtureValidator(t))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.Upload(ctx, session, id.String(), raw, "ordinary-ios-profile-proof"); err != nil {
		t.Fatalf("ordinary device baseline: %v", err)
	}
	if _, err := h.ApplicationPool().Exec(ctx, `UPDATE mdm_enrolments SET enrolment_type='user-enrollment-device' WHERE id=$1`, id); err != nil {
		t.Fatal(err)
	}
	before, err := rawProfileEffectCounts(ctx, h)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.Upload(ctx, session, id.String(), raw, "user-enrollment-profile-proof"); err == nil {
		t.Fatal("UE-forbidden SetupAssistant payload accepted")
	}
	after, err := rawProfileEffectCounts(ctx, h)
	if err != nil {
		t.Fatal(err)
	}
	if before != after {
		t.Fatalf("refusal produced effects: %v -> %v", before, after)
	}
}

func TestPostgresStoreReplaysOneProfileDeliveryForTheSameKeyAndPayload(t *testing.T) {
	t.Parallel()
	harness := startProfileSchema(t)
	ctx := context.Background()
	session := seedProfileOwner(ctx, t, harness)
	enrolmentID := seedProfileDeliveryTarget(ctx, t, harness)
	service, err := NewService(NewPostgresStore(harness.ApplicationPool(), audit.NewPostgresAppender()), fixtureValidator(t))
	if err != nil {
		t.Fatal(err)
	}

	raw := []byte(strings.ReplaceAll(validProfileXML(), "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", "AAAAAAAA-AAAA-4AAA-8AAA-AAAAAAAAAAAA"))
	first, err := service.Upload(ctx, session, enrolmentID.String(), raw, "profile-delivery-key")
	if err != nil {
		t.Fatalf("first Upload() error = %v", err)
	}
	replayed, err := service.Upload(ctx, session, enrolmentID.String(), raw, "profile-delivery-key")
	if err != nil {
		t.Fatalf("replayed Upload() error = %v", err)
	}
	if replayed.ID != first.ID || replayed.CommandUUID != first.CommandUUID || !replayed.RequestedAt.Equal(first.RequestedAt) {
		t.Errorf("replayed delivery = %#v, want delivery %#v", replayed, first)
	}
	var deliveries, commands int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT (SELECT count(*) FROM mdm_profile_deliveries), (SELECT count(*) FROM mdm_commands)`).Scan(&deliveries, &commands); err != nil {
		t.Fatal(err)
	}
	if deliveries != 1 || commands != 1 {
		t.Fatalf("replayed effects deliveries=%d commands=%d, want 1 and 1", deliveries, commands)
	}
	var storedUUID string
	var storedRaw []byte
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT profile_uuid::text, raw_profile FROM mdm_profiles`).Scan(&storedUUID, &storedRaw); err != nil {
		t.Fatal(err)
	}
	const wantUUID = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	if storedUUID != wantUUID || first.ProfileUUID != wantUUID || replayed.ProfileUUID != wantUUID || string(storedRaw) != string(raw) {
		t.Fatalf("profile UUIDs stored=%q first=%q replayed=%q, want %q with unchanged XML bytes (equal=%t)", storedUUID, first.ProfileUUID, replayed.ProfileUUID, wantUUID, string(storedRaw) == string(raw))
	}

	if _, err := harness.MigrationPool().Exec(ctx, `DELETE FROM mdm_enrolments WHERE id=$1`, enrolmentID); err != nil {
		t.Fatalf("delete enrollment with delivery receipt: %v", err)
	}
}

func TestRawFileVaultRefusalPrecedesPersistedHistoricalReceipt(t *testing.T) {
	t.Parallel()
	harness := startProfileSchema(t)
	ctx := context.Background()
	session := seedProfileOwner(ctx, t, harness)
	enrolmentID := seedProfileDeliveryTarget(ctx, t, harness)
	service, err := NewService(NewPostgresStore(harness.ApplicationPool(), audit.NewPostgresAppender()), fixtureValidator(t))
	if err != nil {
		t.Fatal(err)
	}
	const key = "historical-filevault-replay"
	if _, err := service.Upload(ctx, session, enrolmentID.String(), []byte(validProfileXML()), key); err != nil {
		t.Fatal(err)
	}
	for _, payloadType := range []string{"com.apple.security.FDERecoveryKeyEscrow", "com.apple.security.FDERecoveryRedirect", "com.apple.MCX.FileVault2"} {
		raw := []byte(strings.Replace(validProfileXML(), "com.apple.TCC.configuration-profile-policy", payloadType, 1))
		// Model a receipt created before this rule for these exact bytes. A late
		// refusal must win even when the historical receipt would match.
		fingerprint := profileRequestFingerprint(enrolmentID, sha256.Sum256(raw), "raw_upload", "upload", session.UserID)
		digest := profileDeliveryDigest("brewmdm.mdm-profile-delivery-idempotency/v1", []byte(key))
		updated, err := harness.MigrationPool().Exec(ctx, `UPDATE mdm_profile_intent_receipts SET request_fingerprint=$1 WHERE idempotency_digest=$2`, fingerprint[:], digest[:])
		if err != nil || updated.RowsAffected() != 1 {
			t.Fatalf("seed historical receipt: updated=%d error=%v", updated.RowsAffected(), err)
		}
		before, err := rawProfileEffectCounts(ctx, harness)
		if err != nil {
			t.Fatal(err)
		}
		_, err = service.Upload(ctx, session, enrolmentID.String(), raw, key)
		var refused *ErrRefusedPayloadType
		if !errors.As(err, &refused) || refused.PayloadType != payloadType {
			t.Fatalf("replayed %s: %v", payloadType, err)
		}
		after, err := rawProfileEffectCounts(ctx, harness)
		if err != nil || before != after {
			t.Fatalf("replay effects before=%v after=%v error=%v", before, after, err)
		}
	}
}

func rawProfileEffectCounts(ctx context.Context, harness *testdb.Harness) ([7]int, error) {
	var counts [7]int
	err := harness.ApplicationPool().QueryRow(ctx, `SELECT
	 (SELECT count(*) FROM mdm_profiles),
	 (SELECT count(*) FROM mdm_profile_deliveries),
	 (SELECT count(*) FROM mdm_profile_assignments),
	 (SELECT count(*) FROM mdm_commands),
	 (SELECT count(*) FROM mdm_enrolment_queue),
	 (SELECT count(*) FROM mdm_profile_intent_receipts),
	 (SELECT count(*) FROM audit_events) + (SELECT count(*) FROM outbox_events)`).Scan(&counts[0], &counts[1], &counts[2], &counts[3], &counts[4], &counts[5], &counts[6])
	return counts, err
}

func TestPostgresStoreRefusesChangedPayloadForAnIdempotencyKey(t *testing.T) {
	t.Parallel()
	harness := startProfileSchema(t)
	ctx := context.Background()
	session := seedProfileOwner(ctx, t, harness)
	enrolmentID := seedProfileDeliveryTarget(ctx, t, harness)
	service, err := NewService(NewPostgresStore(harness.ApplicationPool(), audit.NewPostgresAppender()), fixtureValidator(t))
	if err != nil {
		t.Fatal(err)
	}

	if _, err := service.Upload(ctx, session, enrolmentID.String(), []byte(validProfileXML()), "profile-delivery-key"); err != nil {
		t.Fatalf("first Upload() error = %v", err)
	}
	changed := []byte(strings.NewReplacer(
		"Example profile", "Changed profile",
		"aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", "cccccccc-cccc-4ccc-8ccc-cccccccccccc",
		"bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb", "dddddddd-dddd-4ddd-8ddd-dddddddddddd",
	).Replace(validProfileXML()))
	if _, err := service.Upload(ctx, session, enrolmentID.String(), changed, "profile-delivery-key"); !errors.Is(err, ErrConflict) {
		t.Fatalf("changed idempotency reuse error = %v, want conflict", err)
	}
}

func TestOperatorMayAuthorAndRemovePPPC(t *testing.T) {
	t.Parallel()
	harness := startProfileSchema(t)
	ctx := context.Background()
	session := seedProfileOwnerWithRole(ctx, t, harness, "operator")
	enrolmentID := seedProfileDeliveryTarget(ctx, t, harness)
	service, err := NewService(NewPostgresStore(harness.ApplicationPool(), audit.NewPostgresAppender()), fixtureValidator(t))
	if err != nil {
		t.Fatal(err)
	}
	delivery, err := service.Upload(ctx, session, enrolmentID.String(), []byte(validProfileXML()), "profile-pppc-operator-key")
	if err != nil {
		t.Fatalf("Operator PPPC upload: %v", err)
	}
	if _, err := service.Remove(ctx, session, enrolmentID.String(), delivery.ProfileIdentifier, "profile-pppc-operator-remove"); err != nil {
		t.Fatalf("Operator assigned PPPC removal: %v", err)
	}
	request := PPPCEditorSaveRequest{EnrolmentID: enrolmentID.String(), DisplayName: "Privacy", ProfileIdentifier: "com.example.operator-pppc-editor", Payload: []byte(`{"Services":{"AddressBook":[{"Identifier":"com.example.app","IdentifierType":"bundleID","CodeRequirement":"identifier com.example.app","Authorization":"Allow"}]}}`)}
	if _, err := service.SavePPPCEditor(ctx, session, request, "profile-pppc-operator-editor"); err != nil {
		t.Fatalf("Operator PPPC editor: %v", err)
	}
	var nonuniform int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_profile_intent_receipts WHERE authority <> 'operations.create'`).Scan(&nonuniform); err != nil || nonuniform != 0 {
		t.Fatalf("nonuniform PPPC receipts = %d: %v", nonuniform, err)
	}
}

func TestListForEnrolmentSkipsLayerOwnedDocuments(t *testing.T) {
	t.Parallel()
	harness := startProfileSchemaWithLedger(t)
	ctx := context.Background()
	session := seedProfileOwner(ctx, t, harness)
	enrolmentID := seedProfileDeliveryTarget(ctx, t, harness)
	assignmentID := uuid.New()
	tx, err := harness.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `INSERT INTO mdm_layer_assignments
(id, authoring_kind, selector_kind, enrolment_id, display_name, current_revision, created_by_user_id, created_at)
VALUES ($1, 'profile', 'device', $2, 'Layer document', 1, $3, clock_timestamp())`, assignmentID, enrolmentID, session.UserID); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO mdm_layer_assignment_revisions
(assignment_id, revision, state, actor_user_id, actor_session_id, idempotency_digest, request_fingerprint, created_at)
VALUES ($1, 1, 'retracted', $2, $3, $4, $5, clock_timestamp())`, assignmentID, session.UserID, session.ID, bytes.Repeat([]byte{1}, 32), make([]byte, 32)); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO mdm_profile_documents
(id, enrolment_id, layer_assignment_id, profile_identifier, profile_uuid, payload_uuid)
VALUES ($1, $2, $3, 'com.brewmdm.layer.test', $4, $5)`, uuid.New(), enrolmentID, assignmentID, uuid.New(), uuid.New()); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	store := NewPostgresStore(harness.ApplicationPool(), audit.NewPostgresAppender())
	deliveries, err := store.ListForEnrolment(ctx, session, enrolmentID.String())
	if err != nil {
		t.Fatalf("ListForEnrolment layer-owned document: %v", err)
	}
	for _, delivery := range deliveries {
		if delivery.ProfileIdentifier == "com.brewmdm.layer.test" {
			t.Fatalf("layer-owned document appeared as direct delivery: %#v", delivery)
		}
	}
}

func TestDirectProfileReceiptRequiresBothActors(t *testing.T) {
	t.Parallel()
	harness := startProfileSchemaWithLedger(t)
	ctx := context.Background()
	session := seedProfileOwner(ctx, t, harness)
	enrolmentID := seedProfileDeliveryTarget(ctx, t, harness)
	assignmentID := uuid.New()
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO mdm_profile_assignments
(id,enrolment_id,profile_identifier,desired_present,desired_route,route_reason,route_input_digest,generation,transition_state)
VALUES ($1,$2,'com.example.receipt-actor-test',false,'imperative','imperative_below_product_floor',$3,1,'absent')`, assignmentID, enrolmentID, make([]byte, 32)); err != nil {
		t.Fatal(err)
	}
	for i, candidate := range []struct {
		userID, sessionID any
	}{
		{nil, session.ID},
		{session.UserID, nil},
		{nil, nil},
	} {
		_, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO mdm_profile_intent_receipts
(id,idempotency_digest,request_fingerprint,assignment_id,generation,actor_user_id,actor_session_id,authority,desired_present,authorised_profile_set_digest)
VALUES ($1,$2,$3,$4,1,$5,$6,'operations.create',false,$7)`, uuid.New(), bytes.Repeat([]byte{byte(i + 1)}, 32), make([]byte, 32), assignmentID, candidate.userID, candidate.sessionID, make([]byte, 32))
		if err == nil || !strings.Contains(err.Error(), "mdm_profile_intent_receipts_layer_actor_check") {
			t.Fatalf("invalid direct receipt actors %#v: error = %v", candidate, err)
		}
	}
}

func TestArbitraryRemovalRequiresAdministrativeAccess(t *testing.T) {
	harness := startProfileSchema(t)
	ctx := context.Background()
	session := seedProfileOwnerWithRole(ctx, t, harness, "operator")
	enrolmentID := seedProfileDeliveryTarget(ctx, t, harness)
	service, err := NewService(NewPostgresStore(harness.ApplicationPool(), audit.NewPostgresAppender()), fixtureValidator(t))
	if err != nil {
		t.Fatal(err)
	}
	for _, identifier := range []string{"app.brewmdm.enrollment", "com.example.unassigned"} {
		if _, err := service.Remove(ctx, session, enrolmentID.String(), identifier, "arbitrary-remove-operator"); !errors.Is(err, ErrForbidden) {
			t.Fatalf("arbitrary removal of %s by an Operator = %v", identifier, err)
		}
	}
	assertNoProfileDeliveryEffects(ctx, t, harness)
	owner := seedProfileOwner(ctx, t, harness)
	// Routine removal of an ordinary profile retains the existing authority.
	// The management profile itself may only be removed with Remove management.
	if _, err := harness.AdminPool().Exec(ctx, `UPDATE sessions SET fresh_at=clock_timestamp()-interval '1 hour' WHERE id=$1`, owner.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := service.Remove(ctx, owner, enrolmentID.String(), "app.brewmdm.enrollment", "arbitrary-remove-management-profile"); !errors.Is(err, ErrForbidden) {
		t.Fatalf("Owner bypassed Remove management via generic removal: %v", err)
	}
	assertNoProfileDeliveryEffects(ctx, t, harness)
	signal := auth.WithStepUpSignal(ctx)
	removal, err := service.Remove(signal, owner, enrolmentID.String(), "com.example.unassigned", "arbitrary-remove-owner")
	if err != nil || removal.CommandUUID == "" || removal.State != "queued" || auth.StepUpRequired(signal) {
		t.Fatalf("Owner arbitrary removal an hour after sign-in = %#v, error = %v, marked=%t", removal, err, auth.StepUpRequired(signal))
	}
	admin := seedProfileOwnerWithRole(ctx, t, harness, "admin")
	if removal, err := service.Remove(ctx, admin, enrolmentID.String(), "com.example.another", "arbitrary-remove-admin"); err != nil || removal.CommandUUID == "" || removal.State != "queued" {
		t.Fatalf("Admin arbitrary removal = %#v, error = %v", removal, err)
	}
}

func TestAssignedEnrolmentIdentifierCannotBeRemoved(t *testing.T) {
	t.Parallel()
	harness := startProfileSchema(t)
	ctx := context.Background()
	session := seedProfileOwnerWithRole(ctx, t, harness, "operator")
	enrolmentID := seedProfileDeliveryTarget(ctx, t, harness)
	_, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO mdm_profile_assignments(id,enrolment_id,profile_identifier,desired_present,desired_route,route_reason,route_input_digest,generation,transition_state) VALUES($1,$2,'app.brewmdm.enrollment',false,'imperative','imperative_below_product_floor',$3,1,'absent')`, uuid.New(), enrolmentID, make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	service, err := NewService(NewPostgresStore(harness.ApplicationPool(), audit.NewPostgresAppender()), fixtureValidator(t))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.Remove(ctx, session, enrolmentID.String(), "app.brewmdm.enrollment", "assigned-enrolment-remove"); !errors.Is(err, ErrForbidden) {
		t.Fatalf("assigned enrolment identifier removal = %v", err)
	}
}

func TestDirectAuthoringCannotClaimLayerIdentifiers(t *testing.T) {
	t.Parallel()
	harness := startProfileSchema(t)
	ctx := context.Background()
	session := seedProfileOwnerWithRole(ctx, t, harness, "operator")
	enrolmentID := seedProfileDeliveryTarget(ctx, t, harness)
	service, err := NewService(NewPostgresStore(harness.ApplicationPool(), audit.NewPostgresAppender()), fixtureValidator(t))
	if err != nil {
		t.Fatal(err)
	}
	raw := []byte(strings.Replace(validProfileXML(), "com.example.profile", "com.brewmdm.layer.raw", 1))
	if _, err := service.Upload(ctx, session, enrolmentID.String(), raw, "layer-reserved-raw-upload"); !errors.Is(err, ErrConflict) {
		t.Fatalf("direct layer identifier upload = %v, want conflict", err)
	}
	// The patcher identifier is refused on the profile and on an inner payload.
	const patcher = "com.brewmdm.third-party-patcher.preferences"
	for _, identifier := range []string{"com.example.profile", "com.example.payload"} {
		raw := []byte(strings.Replace(validProfileXML(), identifier, patcher, 1))
		if _, err := service.Upload(ctx, session, enrolmentID.String(), raw, "patcher-reserved-"+identifier); !errors.Is(err, ErrInvalidProfile) {
			t.Fatalf("direct upload replacing %s = %v, want invalid profile", identifier, err)
		}
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO mdm_profile_assignments
(id,enrolment_id,profile_identifier,desired_present,desired_route,route_reason,route_input_digest,generation,transition_state)
VALUES ($1,$2,'com.brewmdm.layer.owned',false,'imperative','imperative_below_product_floor',$3,1,'absent')`, uuid.New(), enrolmentID, make([]byte, 32)); err != nil {
		t.Fatal(err)
	}
	if _, err := service.Remove(ctx, session, enrolmentID.String(), "com.brewmdm.layer.owned", "layer-reserved-assigned-remove"); !errors.Is(err, ErrConflict) {
		t.Fatalf("direct layer identifier removal = %v, want conflict", err)
	}
}

func TestDirectWritesRefuseLayerOwnedAssignment(t *testing.T) {
	t.Parallel()
	h := startProfileSchemaWithLedger(t)
	ctx := context.Background()
	operator := seedProfileOwnerWithRole(ctx, t, h, "operator")
	enrolment := seedProfileDeliveryTarget(ctx, t, h)
	assignment := uuid.New()
	if _, err := h.MigrationPool().Exec(ctx, `INSERT INTO mdm_profile_assignments(id,enrolment_id,profile_identifier,owner,layer_generation,desired_present,desired_route,route_reason,route_input_digest,generation,transition_state) VALUES($1,$2,'com.example.profile','layer',1,false,'imperative','imperative_below_product_floor',$3,1,'absent')`, assignment, enrolment, make([]byte, 32)); err != nil {
		t.Fatal(err)
	}
	service, err := NewService(NewPostgresStore(h.ApplicationPool(), audit.NewPostgresAppender()), fixtureValidator(t))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.Upload(ctx, operator, enrolment.String(), []byte(validProfileXML()), "layer-owned-direct-upload"); !errors.Is(err, ErrConflict) {
		t.Fatalf("upload to layer-owned row: %v", err)
	}
	if _, err := service.Remove(ctx, operator, enrolment.String(), "com.example.profile", "layer-owned-direct-remove"); !errors.Is(err, ErrConflict) {
		t.Fatalf("remove layer-owned row: %v", err)
	}
	var owner string
	var present bool
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT owner,desired_present FROM mdm_profile_assignments WHERE id=$1`, assignment).Scan(&owner, &present); err != nil || owner != "layer" || present {
		t.Fatalf("assignment changed owner=%q present=%t err=%v", owner, present, err)
	}
}

func TestPPPCEditorPersistsStableDocumentRevisionAndUsesCommonRoute(t *testing.T) {
	t.Parallel()
	harness := startProfileSchema(t)
	ctx := context.Background()
	session := seedProfileOwner(ctx, t, harness)
	enrolmentID := seedProfileDeliveryTarget(ctx, t, harness)
	service, err := NewService(NewPostgresStore(harness.ApplicationPool(), audit.NewPostgresAppender()), fixtureValidator(t))
	if err != nil {
		t.Fatal(err)
	}
	request := PPPCEditorSaveRequest{EnrolmentID: enrolmentID.String(), DisplayName: "Endpoint privacy policy", ProfileIdentifier: "com.example.pppc", Payload: []byte(`{"Services":{"AddressBook":[{"Identifier":"com.example.agent","IdentifierType":"bundleID","CodeRequirement":"identifier com.example.agent and anchor apple generic","Authorization":"Allow"}]}}`)}
	first, err := service.SavePPPCEditor(ctx, session, request, "pppc-editor-create-key")
	if err != nil {
		t.Fatal(err)
	}
	if first.Assignment.Source != "editor_pppc" || first.Assignment.SelectedRoute != string(RouteImperative) || first.Document.ProfileUUID == "" || first.Document.PayloadUUID == "" {
		t.Fatalf("first=%#v", first)
	}
	request.DocumentID = first.Document.ID
	request.DisplayName = "Endpoint privacy policy revision"
	second, err := service.SavePPPCEditor(ctx, session, request, "pppc-editor-revise-key")
	if err != nil {
		t.Fatal(err)
	}
	if second.Document.ProfileUUID != first.Document.ProfileUUID || second.Document.PayloadUUID != first.Document.PayloadUUID || second.Document.RevisionID == first.Document.RevisionID || second.Assignment.Generation != 2 {
		t.Fatalf("second=%#v first=%#v", second, first)
	}
	third, err := service.SavePPPCEditor(ctx, session, request, "pppc-editor-semantic-noop")
	if err != nil {
		t.Fatal(err)
	}
	if third.Document.RevisionID != second.Document.RevisionID || third.Document.ProfileID != second.Document.ProfileID || third.Assignment.Generation != second.Assignment.Generation || third.Assignment.Source != "editor_pppc" {
		t.Fatalf("semantic no-op third=%#v second=%#v", third, second)
	}
	var raw []byte
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT raw_profile FROM mdm_profiles WHERE id=$1`, second.Document.ProfileID).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	if _, err := service.Upload(ctx, session, enrolmentID.String(), raw, "pppc-editor-raw-collision"); !errors.Is(err, ErrConflict) {
		t.Fatalf("raw editor-identity collision error = %v, want conflict", err)
	}
	var documents, revisions, editorProfiles int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT (SELECT count(*) FROM mdm_profile_documents),(SELECT count(*) FROM mdm_profile_document_revisions),(SELECT count(*) FROM mdm_profiles WHERE source='editor_pppc')`).Scan(&documents, &revisions, &editorProfiles); err != nil {
		t.Fatal(err)
	}
	if documents != 1 || revisions != 2 || editorProfiles != 2 {
		t.Fatalf("documents=%d revisions=%d profiles=%d", documents, revisions, editorProfiles)
	}
}

func TestPostgresStorePersistsImperativeRouteOwnership(t *testing.T) {
	t.Parallel()
	harness := startProfileSchema(t)
	ctx := context.Background()
	session := seedProfileOwner(ctx, t, harness)
	enrolmentID := seedProfileDeliveryTarget(ctx, t, harness)
	store := NewPostgresStore(harness.ApplicationPool(), audit.NewPostgresAppender())
	service, err := NewService(store, fixtureValidator(t))
	if err != nil {
		t.Fatal(err)
	}
	delivery, err := service.Upload(ctx, session, enrolmentID.String(), []byte(validProfileXML()), "profile-route-upload-key")
	if err != nil {
		t.Fatal(err)
	}
	if delivery.SelectedRoute != string(RouteImperative) || delivery.Generation != 1 || delivery.CommandUUID == "" {
		t.Fatalf("delivery = %#v", delivery)
	}
	var actions, ownership int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT (SELECT count(*) FROM mdm_profile_route_actions), (SELECT count(*) FROM mdm_profile_command_ownership)`).Scan(&actions, &ownership); err != nil {
		t.Fatal(err)
	}
	if actions != 1 || ownership != 1 {
		t.Fatalf("actions=%d ownership=%d, want 1,1", actions, ownership)
	}
}

func TestPostgresStorePersistsEligibleDeclarativeRouteAndExactProfileURL(t *testing.T) {
	t.Parallel()
	harness := startProfileSchema(t)
	ctx := context.Background()
	session := seedProfileOwner(ctx, t, harness)
	enrolmentID := seedProfileDeliveryTarget(ctx, t, harness)
	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE mdm_devices SET os_version='15.0' WHERE device_channel_id=(SELECT device_channel_id FROM mdm_enrolments WHERE id=$1)`, enrolmentID); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE mdm_enrolments SET supervised=true,ddm_client_capabilities=$2 WHERE id=$1`, enrolmentID, []byte(`{"supported-payloads":{"declarations":{"activations":["com.apple.activation.simple"],"configurations":["com.apple.configuration.legacy"]}}}`)); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO mdm_enrolment_declarative_state(enrolment_id,enabled_by) VALUES($1,'test')`, enrolmentID); err != nil {
		t.Fatal(err)
	}
	store := NewPostgresStore(harness.ApplicationPool(), audit.NewPostgresAppender(), RoutingConfig{DeclarativeEnabled: true, ProfileHostReady: true, ProfileOrigin: "https://mdm-assets.brewmdm.uk"})
	service, err := NewService(store, fixtureValidator(t))
	if err != nil {
		t.Fatal(err)
	}
	seedProfileCapabilityReport(ctx, t, harness, enrolmentID)
	delivery, err := service.Upload(ctx, session, enrolmentID.String(), []byte(validProfileXML()), "profile-declarative-route-key")
	if err != nil {
		t.Fatal(err)
	}
	if delivery.SelectedRoute != string(RouteDeclarative) || delivery.DeclarationID == "" || delivery.TransitionState != "declarative_apply_pending" {
		t.Fatalf("delivery=%#v", delivery)
	}
	var requestType, profileURL string
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT command.request_type,revision.payload->>'ProfileURL' FROM mdm_profile_assignments assignment JOIN mdm_declarations declaration ON declaration.id=assignment.profile_declaration_id JOIN mdm_declaration_revisions revision ON revision.id=declaration.current_revision_id JOIN mdm_profile_command_ownership ownership ON ownership.assignment_id=assignment.id AND ownership.generation=assignment.generation JOIN mdm_enrolment_queue queue ON queue.id=ownership.queue_id JOIN mdm_commands command ON command.id=queue.command_id WHERE assignment.id=$1`, delivery.AssignmentID).Scan(&requestType, &profileURL); err != nil {
		t.Fatal(err)
	}
	if requestType != "DeclarativeManagement" || profileURL != "https://mdm-assets.brewmdm.uk/mdm/v1/profiles/"+delivery.ProfileID {
		t.Fatalf("type=%q url=%q", requestType, profileURL)
	}
	if _, err := harness.MigrationPool().Exec(ctx, `UPDATE mdm_devices SET authentication_generation=gen_random_uuid() WHERE device_channel_id=(SELECT device_channel_id FROM mdm_enrolments WHERE id=$1)`, enrolmentID); err != nil {
		t.Fatal(err)
	}
	changed := []byte(strings.Replace(validProfileXML(), "Example profile", "After re-enrolment", 1))
	stale, err := service.Upload(ctx, session, enrolmentID.String(), changed, "profile-stale-capability-key")
	if err != nil || stale.SelectedRoute != string(RouteImperative) {
		t.Fatalf("stale capability selected route=%s err=%v", stale.SelectedRoute, err)
	}
	seedProfileCapabilityReport(ctx, t, harness, enrolmentID)
	renewed, err := service.Upload(ctx, session, enrolmentID.String(), []byte(validProfileXML()), "profile-renewed-capability-key")
	if err != nil || renewed.SelectedRoute != string(RouteDeclarative) {
		t.Fatalf("renewed capability selected route=%s err=%v", renewed.SelectedRoute, err)
	}
}

func TestDeclarativeCapabilityResetRequiresInspectionAndInstallationRights(t *testing.T) {
	t.Parallel()
	harness := startProfileSchema(t)
	ctx := context.Background()
	session := seedProfileOwner(ctx, t, harness)
	enrolmentID := seedProfileDeliveryTarget(ctx, t, harness)
	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE mdm_devices SET os_version='15.0' WHERE device_channel_id=(SELECT device_channel_id FROM mdm_enrolments WHERE id=$1)`, enrolmentID); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE mdm_enrolments SET supervised=true,ddm_client_capabilities=$2 WHERE id=$1`, enrolmentID, []byte(`{"supported-payloads":{"declarations":{"activations":["com.apple.activation.simple"],"configurations":["com.apple.configuration.legacy"]}}}`)); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO mdm_enrolment_declarative_state(enrolment_id,enabled_by) VALUES($1,'test')`, enrolmentID); err != nil {
		t.Fatal(err)
	}
	store := NewPostgresStore(harness.ApplicationPool(), audit.NewPostgresAppender(), RoutingConfig{DeclarativeEnabled: true, ProfileHostReady: true, ProfileOrigin: "https://mdm-assets.brewmdm.uk"})
	service, err := NewService(store, fixtureValidator(t))
	if err != nil {
		t.Fatal(err)
	}
	seedProfileCapabilityReport(ctx, t, harness, enrolmentID)
	if _, err := service.Upload(ctx, session, enrolmentID.String(), []byte(validProfileXML()), "capability-reset-first-key"); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.MigrationPool().Exec(ctx, `UPDATE mdm_enrolments SET ddm_client_capabilities='{}'::jsonb WHERE id=$1; UPDATE mdm_issued_access_rights SET rights_mask=2 WHERE enrolment_id=$1`, pgx.QueryExecModeSimpleProtocol, enrolmentID); err != nil {
		t.Fatal(err)
	}
	changed := []byte(strings.Replace(validProfileXML(), "Example profile", "Changed after reset", 1))
	if _, err := service.Upload(ctx, session, enrolmentID.String(), changed, "capability-reset-refused-key"); !errors.Is(err, ErrForbidden) {
		t.Fatalf("missing inspection error=%v", err)
	}
	var generation int64
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT generation FROM mdm_profile_assignments WHERE enrolment_id=$1`, enrolmentID).Scan(&generation); err != nil || generation != 1 {
		t.Fatalf("generation=%d err=%v", generation, err)
	}
	if _, err := harness.MigrationPool().Exec(ctx, `UPDATE mdm_issued_access_rights SET rights_mask=1 WHERE enrolment_id=$1`, enrolmentID); err != nil {
		t.Fatal(err)
	}
	if _, err := service.Upload(ctx, session, enrolmentID.String(), changed, "capability-reset-no-install-key"); !errors.Is(err, ErrForbidden) {
		t.Fatalf("missing installation error=%v", err)
	}
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT generation FROM mdm_profile_assignments WHERE enrolment_id=$1`, enrolmentID).Scan(&generation); err != nil || generation != 1 {
		t.Fatalf("generation after missing installation=%d err=%v", generation, err)
	}
	if _, err := harness.MigrationPool().Exec(ctx, `UPDATE mdm_issued_access_rights SET rights_mask=3 WHERE enrolment_id=$1`, enrolmentID); err != nil {
		t.Fatal(err)
	}
	delivery, err := service.Upload(ctx, session, enrolmentID.String(), changed, "capability-reset-accepted-key")
	if err != nil {
		t.Fatal(err)
	}
	if delivery.Generation != 2 || delivery.TransitionState != "declarative_withdrawal_observation_pending" {
		t.Fatalf("delivery=%#v", delivery)
	}
	var requestType string
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT command.request_type FROM mdm_profile_command_ownership ownership JOIN mdm_enrolment_queue queue ON queue.id=ownership.queue_id JOIN mdm_commands command ON command.id=queue.command_id WHERE ownership.assignment_id=$1 AND ownership.generation=2`, delivery.AssignmentID).Scan(&requestType); err != nil || requestType != "ProfileList" {
		t.Fatalf("requestType=%q err=%v", requestType, err)
	}
}

func TestPostgresStoreReusesExactProfileForDistinctDeliveryKeys(t *testing.T) {
	t.Parallel()
	harness := startProfileSchema(t)
	ctx := context.Background()
	session := seedProfileOwner(ctx, t, harness)
	enrolmentID := seedProfileDeliveryTarget(ctx, t, harness)
	service, err := NewService(NewPostgresStore(harness.ApplicationPool(), audit.NewPostgresAppender()), fixtureValidator(t))
	if err != nil {
		t.Fatal(err)
	}

	first, err := service.Upload(ctx, session, enrolmentID.String(), []byte(validProfileXML()), "profile-delivery-key-one")
	if err != nil {
		t.Fatalf("first Upload() error = %v", err)
	}
	second, err := service.Upload(ctx, session, enrolmentID.String(), []byte(validProfileXML()), "profile-delivery-key-two")
	if err != nil {
		t.Fatalf("second Upload() error = %v", err)
	}
	if first.ProfileID != second.ProfileID {
		t.Fatalf("exact profile IDs = %q and %q, want reuse", first.ProfileID, second.ProfileID)
	}
	assertProfileDeliveryCounts(ctx, t, harness, 1, 1, 1)
}

func TestPostgresStoreRetainsNewVersionForChangedBytesWithTheSameProfileUUID(t *testing.T) {
	t.Parallel()
	harness := startProfileSchema(t)
	ctx := context.Background()
	session := seedProfileOwner(ctx, t, harness)
	enrolmentID := seedProfileDeliveryTarget(ctx, t, harness)
	service, err := NewService(NewPostgresStore(harness.ApplicationPool(), audit.NewPostgresAppender()), fixtureValidator(t))
	if err != nil {
		t.Fatal(err)
	}

	first, err := service.Upload(ctx, session, enrolmentID.String(), []byte(validProfileXML()), "profile-delivery-key-one")
	if err != nil {
		t.Fatalf("first Upload() error = %v", err)
	}
	changed := []byte(strings.Replace(validProfileXML(), "Example profile", "Updated profile", 1))
	second, err := service.Upload(ctx, session, enrolmentID.String(), changed, "profile-delivery-key-two")
	if err != nil {
		t.Fatalf("changed Upload() error = %v", err)
	}
	if first.ProfileID == second.ProfileID || first.ProfileUUID != second.ProfileUUID {
		t.Fatalf("profile versions = %#v and %#v, want distinct rows with one UUID", first, second)
	}
	assertProfileDeliveryCounts(ctx, t, harness, 2, 2, 2)
}

func TestPostgresStoreRefusesDisabledTargetDuringTheWriteTransaction(t *testing.T) {
	t.Parallel()
	harness := startProfileSchema(t)
	ctx := context.Background()
	session := seedProfileOwner(ctx, t, harness)
	enrolmentID := seedProfileDeliveryTarget(ctx, t, harness)
	store := NewPostgresStore(harness.ApplicationPool(), audit.NewPostgresAppender())
	target, err := store.Target(ctx, session, enrolmentID.String())
	if err != nil {
		t.Fatalf("Target() error = %v", err)
	}
	profile, err := fixtureValidator(t).Validate([]byte(validProfileXML()), target)
	if err != nil {
		t.Fatalf("Validate() error = %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE mdm_enrolments SET enabled = false, token_update_tally = 0, topic = NULL, push_magic = NULL, token_hex = NULL WHERE id = $1`, enrolmentID); err != nil {
		t.Fatal(err)
	}
	payload, err := installProfileCommand(uuid.NewString(), profile.Raw)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.StoreAndEnqueue(ctx, session, fixtureValidator(t), profile.Raw, enrolmentID.String(), uuid.NewString(), payload, "profile-delivery-key"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("StoreAndEnqueue() after target disable error = %v, want target not found", err)
	}
	assertNoProfileDeliveryEffects(ctx, t, harness)
}

func TestPostgresStoreRefusesChangedTargetDuringTheWriteTransaction(t *testing.T) {
	t.Parallel()
	harness := startProfileSchema(t)
	ctx := context.Background()
	session := seedProfileOwner(ctx, t, harness)
	enrolmentID := seedProfileDeliveryTarget(ctx, t, harness)
	store := NewPostgresStore(harness.ApplicationPool(), audit.NewPostgresAppender())
	target, err := store.Target(ctx, session, enrolmentID.String())
	if err != nil {
		t.Fatalf("Target() error = %v", err)
	}
	profile, err := fixtureValidator(t).Validate([]byte(validProfileXML()), target)
	if err != nil {
		t.Fatalf("Validate() error = %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE mdm_devices SET operating_system = 'iOS', platform='ios', model_family='iPhone' WHERE device_channel_id = (SELECT device_channel_id FROM mdm_enrolments WHERE id = $1)`, enrolmentID); err != nil {
		t.Fatal(err)
	}
	payload, err := installProfileCommand(uuid.NewString(), profile.Raw)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.StoreAndEnqueue(ctx, session, fixtureValidator(t), profile.Raw, enrolmentID.String(), uuid.NewString(), payload, "profile-delivery-key"); !errors.Is(err, ErrInvalidProfile) {
		t.Fatalf("StoreAndEnqueue() after target change error = %v, want invalid delivery", err)
	}
	assertNoProfileDeliveryEffects(ctx, t, harness)
}

func TestRemoveExistingPatcherPreferenceProfile(t *testing.T) {
	t.Parallel()
	harness := startProfileSchemaWithLedger(t)
	ctx := context.Background()
	session := seedProfileOwnerWithRole(ctx, t, harness, "operator")
	enrolmentID := seedProfileDeliveryTarget(ctx, t, harness)
	pool := harness.ApplicationPool()
	service, err := NewService(NewPostgresStore(pool, audit.NewPostgresAppender()), fixtureValidator(t))
	if err != nil {
		t.Fatal(err)
	}

	// Model an installed profile from before the domain was reserved. The
	// current authoring path must not be used to seed this historical state.
	const domain = "xyz.techitout.appAutoPatch"
	const identifier = "com.example.third"
	raw := thirdPartyProfile(t, domain, map[string]any{"RequiredLabels": []any{"example"}})
	digest := sha256.Sum256(raw)
	profileID, assignmentID := uuid.New(), uuid.New()
	if _, err := pool.Exec(ctx, `INSERT INTO mdm_profiles
(id,profile_identifier,profile_uuid,display_name,raw_profile,raw_sha256,payload_types,source)
VALUES ($1,$2,'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa','Third party',$3,$4,ARRAY[$5]::text[],'raw_upload')`,
		profileID, identifier, raw, digest[:], domain); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO mdm_profile_assignments
(id,enrolment_id,profile_identifier,desired_profile_id,effective_profile_id,desired_present,desired_route,effective_route,route_reason,route_input_digest,generation,transition_state)
VALUES ($1,$2,$3,$4,$4,true,'imperative','imperative','imperative_below_product_floor',$5,1,'effective')`,
		assignmentID, enrolmentID, identifier, profileID, make([]byte, 32)); err != nil {
		t.Fatal(err)
	}

	removal, err := service.Remove(ctx, session, enrolmentID.String(), identifier, "remove-existing-patcher-preferences")
	if err != nil {
		t.Fatalf("Remove() rejected the existing profile: %v", err)
	}
	var desiredPresent bool
	var requestType, state string
	var payload []byte
	if err := pool.QueryRow(ctx, `SELECT assignment.desired_present, command.request_type, queue.state, command.raw_payload
FROM mdm_profile_assignments assignment
JOIN mdm_enrolment_queue queue ON queue.enrolment_id=assignment.enrolment_id
JOIN mdm_commands command ON command.id=queue.command_id
WHERE assignment.id=$1 AND command.command_uuid=$2`, assignmentID, removal.CommandUUID).Scan(&desiredPresent, &requestType, &state, &payload); err != nil {
		t.Fatalf("read queued removal: %v", err)
	}
	if desiredPresent || requestType != "RemoveProfile" || state != "queued" || !strings.Contains(string(payload), "<string>"+identifier+"</string>") {
		t.Fatalf("removal intent: desired present=%t request=%q state=%q payload=%s", desiredPresent, requestType, state, payload)
	}
	// An Operator may remove the profile. Only an Admin or Owner may send one, and
	// the domain is refused to them too.
	admin := seedProfileOwnerWithRole(ctx, t, harness, "admin")
	if _, err := service.Upload(ctx, admin, enrolmentID.String(), raw, "refuse-new-patcher-preferences"); !errors.Is(err, ErrInvalidProfile) {
		t.Fatalf("Upload() error = %v, want invalid profile for reserved domain", err)
	}
}

func TestPostgresStoreQueuesAuditedProfileRemovalAndReplaysTheExactRequest(t *testing.T) {
	t.Parallel()
	harness := startProfileSchema(t)
	ctx := context.Background()
	session := seedProfileOwner(ctx, t, harness)
	enrolmentID := seedProfileDeliveryTarget(ctx, t, harness)
	service, err := NewService(NewPostgresStore(harness.ApplicationPool(), audit.NewPostgresAppender()), fixtureValidator(t))
	if err != nil {
		t.Fatal(err)
	}

	first, err := service.Remove(ctx, session, enrolmentID.String(), "com.example.enrolment", "profile-removal-key")
	if err != nil {
		t.Fatalf("first Remove() error = %v", err)
	}
	if first.State != "queued" {
		t.Fatalf("first removal state=%q, want queued", first.State)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE mdm_enrolment_queue
SET state = 'in_flight', sent_at = clock_timestamp(), attempts = 1
WHERE command_id = (SELECT id FROM mdm_commands WHERE command_uuid = $1)`, first.CommandUUID); err != nil {
		t.Fatal(err)
	}
	replayed, err := service.Remove(ctx, session, enrolmentID.String(), "com.example.enrolment", "profile-removal-key")
	if err != nil {
		t.Fatalf("replayed Remove() error = %v", err)
	}
	if replayed.CommandUUID != first.CommandUUID || replayed.EnrolmentID != enrolmentID.String() || replayed.PayloadIdentifier != "com.example.enrolment" || replayed.State != "queued" {
		t.Fatalf("replayed removal = %#v, first = %#v", replayed, first)
	}
	var requestType string
	var payload []byte
	var commandCount, queueCount, receiptCount, auditCount, outboxCount int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT command.request_type, command.raw_payload,
 (SELECT count(*) FROM mdm_commands),
 (SELECT count(*) FROM mdm_enrolment_queue),
 (SELECT count(*) FROM mdm_profile_removal_receipts),
 (SELECT count(*) FROM audit_events WHERE event_type='mdm.profile-removal.requested'),
 (SELECT count(*) FROM outbox_events)
FROM mdm_commands AS command WHERE command.command_uuid=$1`, first.CommandUUID).Scan(&requestType, &payload, &commandCount, &queueCount, &receiptCount, &auditCount, &outboxCount); err != nil {
		t.Fatal(err)
	}
	if requestType != "RemoveProfile" || !strings.Contains(string(payload), "RemoveProfile") || strings.Contains(string(payload), "<key>Payload</key>") || commandCount != 1 || queueCount != 1 || receiptCount != 1 || auditCount != 1 || outboxCount != 1 {
		t.Fatalf("effects type=%q payload=%q commands=%d queue=%d receipts=%d audits=%d outbox=%d", requestType, payload, commandCount, queueCount, receiptCount, auditCount, outboxCount)
	}
	if _, err := service.Remove(ctx, session, enrolmentID.String(), "com.example.changed", "profile-removal-key"); !errors.Is(err, ErrConflict) {
		t.Fatalf("changed replay error = %v, want conflict", err)
	}
}

func TestPostgresStoreRemovalRefusesOperatorAndRollsBackAuditFailure(t *testing.T) {
	t.Parallel()
	for _, candidate := range []struct {
		name     string
		role     string
		appender audit.Appender
	}{
		{name: "operator", role: "operator", appender: audit.NewPostgresAppender()},
		{name: "audit failure", role: "owner", appender: failingProfileRemovalAppender{}},
	} {
		t.Run(candidate.name, func(t *testing.T) {
			harness := startProfileSchema(t)
			ctx := context.Background()
			session := seedProfileOwnerWithRole(ctx, t, harness, candidate.role)
			enrolmentID := seedProfileDeliveryTarget(ctx, t, harness)
			service, err := NewService(NewPostgresStore(harness.ApplicationPool(), candidate.appender), fixtureValidator(t))
			if err != nil {
				t.Fatal(err)
			}
			if _, err := service.Remove(ctx, session, enrolmentID.String(), "com.example.enrolment", "profile-removal-key"); !errors.Is(err, ErrForbidden) && !errors.Is(err, ErrInvalidDelivery) {
				t.Fatalf("Remove() error = %v", err)
			}
			assertNoProfileRemovalEffects(ctx, t, harness)
		})
	}
}

type failingProfileRemovalAppender struct{}

func (failingProfileRemovalAppender) Append(context.Context, audit.Transaction, audit.Entry) error {
	return errors.New("injected audit append failure")
}

func assertNoProfileRemovalEffects(ctx context.Context, t *testing.T, harness *testdb.Harness) {
	t.Helper()
	var commands, queue, receipts, audits, outbox int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT
	(SELECT count(*) FROM mdm_commands WHERE request_type='RemoveProfile'),
	(SELECT count(*) FROM mdm_enrolment_queue),
	(SELECT count(*) FROM mdm_profile_removal_receipts),
	(SELECT count(*) FROM audit_events WHERE event_type='mdm.profile-removal.requested'),
	(SELECT count(*) FROM outbox_events)`).Scan(&commands, &queue, &receipts, &audits, &outbox); err != nil {
		t.Fatal(err)
	}
	if commands != 0 || queue != 0 || receipts != 0 || audits != 0 || outbox != 0 {
		t.Fatalf("refused removal effects commands=%d queue=%d receipts=%d audits=%d outbox=%d", commands, queue, receipts, audits, outbox)
	}
}

func assertNoProfileDeliveryEffects(ctx context.Context, t *testing.T, harness *testdb.Harness) {
	t.Helper()
	var profiles, deliveries, commands int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT (SELECT count(*) FROM mdm_profiles), (SELECT count(*) FROM mdm_profile_deliveries), (SELECT count(*) FROM mdm_commands)`).Scan(&profiles, &deliveries, &commands); err != nil {
		t.Fatal(err)
	}
	if profiles != 0 || deliveries != 0 || commands != 0 {
		t.Fatalf("refused write effects profiles=%d deliveries=%d commands=%d, want zero", profiles, deliveries, commands)
	}
}

func assertProfileDeliveryCounts(ctx context.Context, t *testing.T, harness *testdb.Harness, wantProfiles, wantDeliveries, wantCommands int) {
	t.Helper()
	var profiles, deliveries, commands int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT (SELECT count(*) FROM mdm_profiles), (SELECT count(*) FROM mdm_profile_deliveries), (SELECT count(*) FROM mdm_commands)`).Scan(&profiles, &deliveries, &commands); err != nil {
		t.Fatal(err)
	}
	if profiles != wantProfiles || deliveries != wantDeliveries || commands != wantCommands {
		t.Fatalf("profile delivery counts profiles=%d deliveries=%d commands=%d, want %d %d %d", profiles, deliveries, commands, wantProfiles, wantDeliveries, wantCommands)
	}
}

// profileSchemaSource is the current schema catalogue, every fragment and no
// migration ledger.
func profileSchemaSource(t *testing.T) appschema.Source {
	t.Helper()
	files := fstest.MapFS{}
	root := os.DirFS("../../../db/schema")
	names, err := fs.Glob(root, "*.sql")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range names {
		content, err := fs.ReadFile(root, name)
		if err != nil {
			t.Fatal(err)
		}
		files[name] = &fstest.MapFile{Data: content}
	}
	source, err := appschema.BuildSQLOnly(files)
	if err != nil {
		t.Fatal(err)
	}
	return source
}

func TestPostgresStoreDirectRemovalRefusesOutOfScopeOperator(t *testing.T) {
	t.Parallel()
	harness := startProfileSchema(t)
	ctx := context.Background()
	owner := seedProfileOwner(ctx, t, harness)
	scopedOperator := seedProfileOwnerWithRole(ctx, t, harness, "operator")
	inScopeOperator := seedProfileOwnerWithRole(ctx, t, harness, "operator")
	enrolmentID := seedProfileDeliveryTarget(ctx, t, harness)
	service, err := NewService(NewPostgresStore(harness.ApplicationPool(), audit.NewPostgresAppender()), fixtureValidator(t))
	if err != nil {
		t.Fatal(err)
	}
	delivery, err := service.Upload(ctx, owner, enrolmentID.String(), []byte(validProfileXML()), "scope-direct-removal-upload")
	if err != nil {
		t.Fatalf("seed assigned profile: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE access_assignments SET limited=true,set_by_user_id=$2,set_at=clock_timestamp() WHERE user_id=$1`, scopedOperator.UserID, owner.UserID); err != nil {
		t.Fatal(err)
	}
	if _, err := service.Remove(ctx, scopedOperator, enrolmentID.String(), delivery.ProfileIdentifier, "out-of-scope-direct-removal"); !errors.Is(err, ErrForbidden) {
		t.Fatalf("out-of-scope operator Remove() = %v, want ErrForbidden", err)
	}
	var desiredPresent bool
	var removals, receipts int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT a.desired_present,
 (SELECT count(*) FROM mdm_commands WHERE request_type='RemoveProfile'),
 (SELECT count(*) FROM mdm_profile_removal_receipts)
FROM mdm_profile_assignments a WHERE a.id=$1`, delivery.AssignmentID).Scan(&desiredPresent, &removals, &receipts); err != nil {
		t.Fatal(err)
	}
	if !desiredPresent || removals != 0 || receipts != 0 {
		t.Fatalf("out-of-scope refusal mutated state: desiredPresent=%t removals=%d receipts=%d", desiredPresent, removals, receipts)
	}
	if _, err := service.Remove(ctx, inScopeOperator, enrolmentID.String(), delivery.ProfileIdentifier, "in-scope-direct-removal"); err != nil {
		t.Fatalf("in-scope operator Remove() = %v", err)
	}
}

// startProfileSchema returns a harness whose database already holds the current
// schema, applied from profileSchemaSource.
func startProfileSchema(t *testing.T) *testdb.Harness {
	t.Helper()
	return testdb.StartWithSchema(t, profileSchemaSource(t))
}

// startProfileSchemaWithLedger is startProfileSchema for the embedded source,
// which also carries the migration ledger.
func startProfileSchemaWithLedger(t *testing.T) *testdb.Harness {
	t.Helper()
	source, err := dbschema.Source()
	if err != nil {
		t.Fatal(err)
	}
	return testdb.StartWithSchema(t, source)
}

func seedProfileOwner(ctx context.Context, t *testing.T, harness *testdb.Harness) auth.Session {
	return seedProfileOwnerWithRole(ctx, t, harness, "owner")
}

func seedProfileOwnerWithRole(ctx context.Context, t *testing.T, harness *testdb.Harness, role string) auth.Session {
	t.Helper()
	userID := uuid.NewString()
	if _, err := harness.ApplicationPool().Exec(ctx, `WITH person AS (INSERT INTO users(id,state) VALUES($1,'active') RETURNING id)
 INSERT INTO access_assignments(user_id,role,limited) SELECT id,$2,false FROM person`, userID, role); err != nil {
		t.Fatal(err)
	}
	session := seedUnprovedProfileSession(ctx, t, harness, userID)
	testdb.SignIn(ctx, t, harness.ApplicationPool(), session.ID)
	return session
}

func seedUnprovedProfileSession(ctx context.Context, t *testing.T, harness *testdb.Harness, userID string) auth.Session {
	t.Helper()
	sessionID := uuid.NewString()
	tokenDigest, csrfDigest := sha256.Sum256([]byte("token:"+sessionID)), sha256.Sum256([]byte("csrf:"+sessionID))
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO sessions (id, user_id, scope, token_digest, csrf_digest, fresh_at, last_seen_at, idle_expires_at, absolute_expires_at) VALUES ($1, $2, 'general', $3, $4, clock_timestamp(), clock_timestamp(), 'infinity'::timestamptz, 'infinity'::timestamptz)`, sessionID, userID, tokenDigest[:], csrfDigest[:]); err != nil {
		t.Fatal(err)
	}
	return auth.Session{ID: sessionID, UserID: userID, Scope: authz.GeneralSession}
}

func seedProfileDeliveryTarget(ctx context.Context, t *testing.T, harness *testdb.Harness) uuid.UUID {
	t.Helper()
	enrolmentID, channelID := uuid.New(), "profile-device-"+uuid.NewString()
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO mdm_devices (device_channel_id, operating_system, os_version, platform, model_family) VALUES ($1, 'macOS', '14.0', 'macos', 'Mac')`, channelID); err != nil {
		t.Fatal(err)
	}
	// Current-observation fixtures seed a synthetic authentication generation
	// (AGENT-NOTES.md); the bounded schema fixtures that predate the column have
	// no declaration status to attribute.
	var hasGeneration bool
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM information_schema.columns WHERE table_schema=current_schema() AND table_name='mdm_devices' AND column_name='authentication_generation')`).Scan(&hasGeneration); err != nil {
		t.Fatal(err)
	}
	if hasGeneration {
		if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE mdm_devices SET authentication_generation=gen_random_uuid() WHERE device_channel_id=$1`, channelID); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO mdm_enrolments (id, normalised_id, device_channel_id, enrolment_type, topic, push_magic, token_hex, enabled, token_update_tally) VALUES ($1, $2, $2, 'device', 'com.apple.mgmt.test', 'magic', 'aa', true, 1)`, enrolmentID, channelID); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO mdm_issued_access_rights (enrolment_id, rights_mask) VALUES ($1, 8191)`, enrolmentID); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(profileStatusSignerDER)
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO mdm_certificate_auth_associations(device_channel_id,certificate_sha256) VALUES($1,$2)`, channelID, digest[:]); err != nil {
		t.Fatal(err)
	}
	return enrolmentID
}

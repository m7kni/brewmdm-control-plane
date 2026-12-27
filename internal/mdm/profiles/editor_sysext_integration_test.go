package profiles

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"os"
	"reflect"
	"testing"

	"github.com/google/uuid"
	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

// Build the real canonical SQL catalogue (including kind-custody fragment 989
// and provisional sysext fragment 994) for an isolated empty database. This is
// source/persistence proof, not a generated-digest or forward-migration proof.
func systemExtensionsCanonicalHarness(t *testing.T) *testdb.Harness {
	t.Helper()
	h := startProfileSchema(t)
	var kindConstraint string
	if err := h.ApplicationPool().QueryRow(context.Background(), `SELECT pg_get_constraintdef(oid) FROM pg_constraint WHERE conrelid='mdm_profile_document_revisions'::regclass AND conname='mdm_profile_document_revision_kind_fkey' AND convalidated`).Scan(&kindConstraint); err != nil || kindConstraint != "FOREIGN KEY (document_id, editor_kind) REFERENCES mdm_profile_documents(id, editor_kind)" {
		t.Fatalf("canonical revision-kind custody=%q err=%v", kindConstraint, err)
	}
	return h
}

func TestSystemExtensionsEditorAuthenticatedSave(t *testing.T) {
	t.Parallel()
	h := systemExtensionsCanonicalHarness(t)
	ctx := context.Background()
	session := seedProfileOwnerWithRole(ctx, t, h, "operator")
	enrolment := seedProfileDeliveryTarget(ctx, t, h)
	service, err := NewService(NewPostgresStore(h.ApplicationPool(), audit.NewPostgresAppender()), fixtureValidator(t))
	if err != nil {
		t.Fatal(err)
	}
	request := SystemExtensionsEditorSaveRequest{EnrolmentID: enrolment.String(), DisplayName: "System extensions", ProfileIdentifier: "app.example.sysext", Payload: []byte(`{"AllowedSystemExtensions":{"TEAMFIXTURE":["app.example.extension"]},"AllowUserOverrides":false}`)}
	first, err := service.SaveSystemExtensionsEditor(ctx, session, request, "sysext-editor-create-key")
	if err != nil {
		t.Fatal(err)
	}
	if first.Assignment.Source != "editor_sysext" || first.Assignment.SelectedRoute != "imperative" || first.Document.ID == "" {
		t.Fatalf("save=%#v", first)
	}
	replay, err := service.SaveSystemExtensionsEditor(ctx, session, request, "sysext-editor-create-key")
	if err != nil || !reflect.DeepEqual(first, replay) {
		t.Fatalf("replay=%#v err=%v", replay, err)
	}
	request.DocumentID = first.Document.ID
	request.DisplayName = "System extensions revision"
	second, err := service.SaveSystemExtensionsEditor(ctx, session, request, "sysext-editor-revise-key")
	if err != nil {
		t.Fatal(err)
	}
	if second.Document.ProfileUUID != first.Document.ProfileUUID || second.Document.PayloadUUID != first.Document.PayloadUUID || second.Document.RevisionID == first.Document.RevisionID || second.Assignment.Generation != 2 {
		t.Fatalf("revision=%#v", second)
	}
	document, err := service.GetSystemExtensionsEditor(ctx, session, first.Document.ID)
	if err != nil || len(document.Revisions) != 2 || document.RevisionID != second.Document.RevisionID {
		t.Fatalf("read=%#v err=%v", document, err)
	}
	var sourceName, kind string
	var documents, revisions, commands, sysextRevisions, ownedProfiles int
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT profile.source,document.editor_kind,(SELECT count(*) FROM mdm_profile_documents),(SELECT count(*) FROM mdm_profile_document_revisions),(SELECT count(*) FROM mdm_commands),(SELECT count(*) FROM mdm_profile_document_revisions WHERE document_id=document.id AND editor_kind='sysext'),(SELECT count(*) FROM mdm_profile_document_profile_owners WHERE document_id=document.id) FROM mdm_profile_documents document JOIN mdm_profile_document_revisions revision ON revision.id=document.current_revision_id JOIN mdm_profiles profile ON profile.id=revision.profile_id WHERE document.id=$1`, first.Document.ID).Scan(&sourceName, &kind, &documents, &revisions, &commands, &sysextRevisions, &ownedProfiles); err != nil || sourceName != "editor_sysext" || kind != "sysext" || documents != 1 || revisions != 2 || commands != 2 || sysextRevisions != 2 || ownedProfiles != 2 {
		t.Fatalf("source=%s kind=%s documents=%d revisions=%d commands=%d sysextRevisions=%d ownedProfiles=%d err=%v", sourceName, kind, documents, revisions, commands, sysextRevisions, ownedProfiles, err)
	}
	invalid := request
	invalid.Payload = []byte(`{"AllowUserOverrides":"false"}`)
	if _, err := service.SaveSystemExtensionsEditor(ctx, session, invalid, "sysext-editor-wrongbool-key"); !errors.Is(err, ErrInvalidProfile) {
		t.Fatalf("wrongbool=%v", err)
	}
	auditor := seedProfileOwnerWithRole(ctx, t, h, "auditor")
	if _, err := service.SaveSystemExtensionsEditor(ctx, auditor, request, "sysext-editor-auditor-key"); !errors.Is(err, ErrForbidden) {
		t.Fatalf("auditor=%v", err)
	}
	invalid = request
	invalid.Payload = []byte(`{"NonRemovableSystemExtensions":{"TEAMFIXTURE":["app.example.extension"]}}`)
	if _, err := service.SaveSystemExtensionsEditor(ctx, session, invalid, "sysext-editor-unavailable-key"); !errors.Is(err, ErrInvalidProfile) {
		t.Fatalf("unavailable field=%v", err)
	}
	var after int
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_profile_document_revisions`).Scan(&after); err != nil || after != 2 {
		t.Fatalf("refusals wrote revisions=%d err=%v", after, err)
	}
	var raw []byte
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT raw_profile FROM mdm_profiles WHERE id=$1`, second.Document.ProfileID).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	if _, err := service.Upload(ctx, session, enrolment.String(), raw, "sysext-editor-raw-collision"); !errors.Is(err, ErrConflict) {
		t.Fatalf("raw collision=%v", err)
	}
	pppc := PPPCEditorSaveRequest(request)
	pppc.Payload = []byte(`{"Services":{"AddressBook":[{"Identifier":"app.example.app","IdentifierType":"bundleID","CodeRequirement":"identifier app.example.app","Authorization":"Allow"}]}}`)
	if _, err := service.GetPPPCEditor(ctx, session, first.Document.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("PPPC read of system extensions document = %v, want not found", err)
	}
	if _, err := service.SavePPPCEditor(ctx, session, pppc, "sysext-editor-pppc-collision"); !errors.Is(err, ErrConflict) {
		t.Fatalf("PPPC kind collision=%v", err)
	}
	unchanged, err := service.GetSystemExtensionsEditor(ctx, session, first.Document.ID)
	if err != nil || !reflect.DeepEqual(unchanged, document) {
		t.Fatalf("kind collision changed the original document: %v", err)
	}
}

func TestSystemExtensionsEditorUsesExistingDeclarativeRoute(t *testing.T) {
	t.Parallel()
	h := systemExtensionsCanonicalHarness(t)
	ctx := context.Background()
	session := seedProfileOwnerWithRole(ctx, t, h, "operator")
	enrolment := seedProfileDeliveryTarget(ctx, t, h)
	if _, err := h.ApplicationPool().Exec(ctx, `UPDATE mdm_devices SET os_version='15.0' WHERE device_channel_id=(SELECT device_channel_id FROM mdm_enrolments WHERE id=$1)`, enrolment); err != nil {
		t.Fatal(err)
	}
	if _, err := h.ApplicationPool().Exec(ctx, `UPDATE mdm_enrolments SET supervised=true,ddm_client_capabilities=$2 WHERE id=$1`, enrolment, []byte(`{"supported-payloads":{"declarations":{"activations":["com.apple.activation.simple"],"configurations":["com.apple.configuration.legacy"]}}}`)); err != nil {
		t.Fatal(err)
	}
	seedProfileCapabilityReport(ctx, t, h, enrolment)
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_enrolment_declarative_state(enrolment_id,enabled_by) VALUES($1,'test')`, enrolment); err != nil {
		t.Fatal(err)
	}
	service, err := NewService(NewPostgresStore(h.ApplicationPool(), audit.NewPostgresAppender(), RoutingConfig{DeclarativeEnabled: true, ProfileHostReady: true, ProfileOrigin: "https://mdm-assets.brewmdm.uk"}), fixtureValidator(t))
	if err != nil {
		t.Fatal(err)
	}
	request := SystemExtensionsEditorSaveRequest{EnrolmentID: enrolment.String(), DisplayName: "System extensions", ProfileIdentifier: "app.example.declarative-sysext", Payload: []byte(`{"AllowUserOverrides":false}`)}
	saved, err := service.SaveSystemExtensionsEditor(ctx, session, request, "sysext-declarative-create-key")
	if err != nil {
		t.Fatal(err)
	}
	if saved.Assignment.SelectedRoute != "declarative" || saved.Assignment.TransitionState != "declarative_apply_pending" || saved.Assignment.Source != "editor_sysext" {
		t.Fatalf("declarative save=%#v", saved)
	}
	var requestType, url string
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT command.request_type,revision.payload->>'ProfileURL' FROM mdm_profile_assignments assignment JOIN mdm_declarations declaration ON declaration.id=assignment.profile_declaration_id JOIN mdm_declaration_revisions revision ON revision.id=declaration.current_revision_id JOIN mdm_profile_command_ownership ownership ON ownership.assignment_id=assignment.id AND ownership.generation=assignment.generation JOIN mdm_enrolment_queue queue ON queue.id=ownership.queue_id JOIN mdm_commands command ON command.id=queue.command_id WHERE assignment.id=$1`, saved.Assignment.AssignmentID).Scan(&requestType, &url); err != nil || requestType != "DeclarativeManagement" || url != "https://mdm-assets.brewmdm.uk/mdm/v1/profiles/"+saved.Document.ProfileID {
		t.Fatalf("route command=%s url=%s err=%v", requestType, url, err)
	}
}

func TestSystemExtensionsActualParentMigrationForward(t *testing.T) {
	t.Parallel()
	h := testdb.StartEmpty(t)
	ctx := context.Background()
	source, err := dbschema.Source()
	if err != nil {
		t.Fatal(err)
	}
	if len(source.Steps) == 0 {
		t.Fatal("actual-parent migration chain is absent")
	}
	// Qualify immutable migration 036, even when the current chain has later steps.
	stepIndex := -1
	for index, candidate := range source.Steps {
		if candidate.ID == "036" {
			stepIndex = index
			break
		}
	}
	if stepIndex == -1 {
		t.Fatal("actual-parent migration 036 is absent")
	}
	step := source.Steps[stepIndex]
	const predecessor = "6bdaccc9a1af089acd57466f453db7a1ff9325c4fd540b1ee54151a63e54ee76"
	if step.ID != "036" || step.FromDigest != predecessor {
		t.Fatalf("actual-parent migration identity=%s from=%s to=%s", step.ID, step.FromDigest, step.ToDigest)
	}
	fragment, err := os.ReadFile("../../../db/schema/000000000994_mdm_sysext_editor_source.sql")
	if err != nil || !bytes.Equal(step.SQL, append([]byte("\n"), fragment...)) {
		t.Fatalf("migration036/canonical994 source correspondence err=%v", err)
	}
	file, err := os.Open("../../../db/migrations/snapshots/" + predecessor + ".sql.gz")
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := file.Close(); err != nil {
			t.Errorf("close predecessor snapshot: %v", err)
		}
	}()
	reader, err := gzip.NewReader(file)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := reader.Close(); err != nil {
			t.Errorf("close predecessor gzip reader: %v", err)
		}
	}()
	prior, err := io.ReadAll(reader)
	if err != nil {
		t.Fatal(err)
	}
	old := appschema.Source{SQL: prior, Digest: sha256.Sum256(prior), Steps: source.Steps[:stepIndex]}
	if old.HexDigest() != step.FromDigest {
		t.Fatal("snapshot digest mismatch")
	}
	// Reconstruct the historical target's exact canonical bytes, retaining the
	// fragment header and omitting only the migration body's checked leading newline.
	targetSQL := append([]byte(nil), prior...)
	targetSQL = append(targetSQL, []byte("-- brewmdm-schema-fragment: 000000000994_mdm_sysext_editor_source.sql\n")...)
	targetSQL = append(targetSQL, step.SQL[1:]...)
	source = appschema.Source{SQL: targetSQL, Digest: sha256.Sum256(targetSQL), Steps: source.Steps[:stepIndex+1]}
	if step.ToDigest != source.HexDigest() {
		t.Fatalf("actual-parent migration identity=%s from=%s to=%s target=%s", step.ID, step.FromDigest, step.ToDigest, source.HexDigest())
	}
	if err := appschema.Apply(ctx, h.MigrationPool(), old); err != nil {
		t.Fatal(err)
	}
	// Immutable 036 predecessor seeding cannot use the current sign-in or target
	// helpers: startup-bound connections came with migration 164.
	userID := uuid.NewString()
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO users(id,role,state) VALUES($1,'operator','active')`, userID); err != nil {
		t.Fatal(err)
	}
	session := seedUnprovedProfileSession(ctx, t, h, userID)
	enrolment, channel := uuid.New(), "historical-sysext-"+uuid.NewString()
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_devices(device_channel_id,operating_system,os_version) VALUES($1,'macOS','14.0')`, channel); err != nil {
		t.Fatal(err)
	}
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,topic,push_magic,token_hex,enabled,token_update_tally) VALUES($1,$2,$2,'device','com.apple.mgmt.test','magic','aa',true,1)`, enrolment, channel); err != nil {
		t.Fatal(err)
	}
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES($1,8191)`, enrolment); err != nil {
		t.Fatal(err)
	}
	signer := sha256.Sum256(profileStatusSignerDER)
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_certificate_auth_associations(device_channel_id,certificate_sha256) VALUES($1,$2)`, channel, signer[:]); err != nil {
		t.Fatal(err)
	}
	if err := appschema.Apply(ctx, h.MigrationPool(), source); err != nil {
		t.Fatal(err)
	}
	if err := appschema.Apply(ctx, h.MigrationPool(), source); err != nil {
		t.Fatal(err)
	}
	var users, enrolments, steps int
	if err := h.MigrationPool().QueryRow(ctx, `SELECT (SELECT count(*) FROM users WHERE id=$1),(SELECT count(*) FROM mdm_enrolments WHERE id=$2),(SELECT count(*) FROM brewmdm_schema_migrations WHERE id=$3)`, session.UserID, enrolment, step.ID).Scan(&users, &enrolments, &steps); err != nil || users != 1 || enrolments != 1 || steps != 1 {
		t.Fatalf("retained users=%d enrolments=%d migration036=%d err=%v", users, enrolments, steps, err)
	}
}

package layercompose

import (
	"context"
	"errors"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiles"
	"github.com/micromdm/plist"
	"testing"
)

func TestQ4SystemExtensionsEditorServiceSave(t *testing.T) {
	t.Parallel()
	h := layerHarness(t)
	ctx := context.Background()
	// layerHarness builds every canonical SQL fragment, including real kind
	// custody (989) and provisional sysext admission (994), in an empty DB.
	// No generated digest or unpublished migration stands in for that invariant.
	var kindConstraint string
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT pg_get_constraintdef(oid) FROM pg_constraint WHERE conrelid='mdm_profile_document_revisions'::regclass AND conname='mdm_profile_document_revision_kind_fkey' AND convalidated`).Scan(&kindConstraint); err != nil || kindConstraint != "FOREIGN KEY (document_id, editor_kind) REFERENCES mdm_profile_documents(id, editor_kind)" {
		t.Fatalf("canonical revision-kind custody=%q err=%v", kindConstraint, err)
	}
	session := layerSession(t, h, "operator")
	enrolment := layerEnrolment(t, h)
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES($1,8191)`, enrolment); err != nil {
		t.Fatal(err)
	}
	validator, err := profiles.NewValidator(1 << 20)
	if err != nil {
		t.Fatal(err)
	}
	service, err := profiles.NewService(profiles.NewPostgresStore(h.ApplicationPool(), audit.NewPostgresAppender()), validator)
	if err != nil {
		t.Fatal(err)
	}
	service.SetLayerAdapter(NewAuthoring(h.ApplicationPool(), validator, nil))
	request := profiles.SystemExtensionsEditorSaveRequest{EnrolmentID: enrolment.String(), DisplayName: "System extensions", ProfileIdentifier: "app.example.service-sysext", Payload: []byte(`{"AllowedSystemExtensions":{"TEAMFIXTURE":["app.example.extension"]}}`)}
	first, err := service.SaveSystemExtensionsEditor(ctx, session, request, "q4-sysext-service-create")
	if err != nil {
		t.Fatal(err)
	}
	if first.Assignment.Source != "editor_sysext" || first.Assignment.LayerRevision != 1 || first.Document.ID == "" {
		t.Fatalf("save=%#v", first)
	}
	request.DocumentID = first.Document.ID
	request.DisplayName = "Revised system extensions"
	second, err := service.SaveSystemExtensionsEditor(ctx, session, request, "q4-sysext-service-revise")
	if err != nil || second.Assignment.LayerRevision != 2 || first.Document.ProfileUUID != second.Document.ProfileUUID || first.Document.RevisionID == second.Document.RevisionID {
		t.Fatalf("revise=%#v err=%v", second, err)
	}
	if _, err := service.SaveSystemExtensionsEditor(ctx, session, request, "q4-sysext-service-revise"); err != nil {
		t.Fatal(err)
	}
	request.Payload = []byte(`{"AllowUserOverrides":"not-a-boolean"}`)
	if _, err := service.SaveSystemExtensionsEditor(ctx, session, request, "q4-sysext-service-wrongbool"); !errors.Is(err, profiles.ErrInvalidProfile) {
		t.Fatalf("wrongbool=%v", err)
	}
	var kind, source string
	var revisions, sysextRevisions, ownedProfiles int
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT document.editor_kind,profile.source,(SELECT count(*) FROM mdm_profile_document_revisions WHERE document_id=document.id),(SELECT count(*) FROM mdm_profile_document_revisions WHERE document_id=document.id AND editor_kind='sysext'),(SELECT count(*) FROM mdm_profile_document_profile_owners WHERE document_id=document.id) FROM mdm_profile_documents document JOIN mdm_profile_document_revisions revision ON revision.id=document.current_revision_id JOIN mdm_profiles profile ON profile.id=revision.profile_id WHERE document.id=$1`, first.Document.ID).Scan(&kind, &source, &revisions, &sysextRevisions, &ownedProfiles); err != nil || kind != "sysext" || source != "editor_sysext" || revisions != 2 || sysextRevisions != 2 || ownedProfiles != 2 {
		t.Fatalf("readback kind=%s source=%s revisions=%d sysextRevisions=%d ownedProfiles=%d err=%v", kind, source, revisions, sysextRevisions, ownedProfiles, err)
	}
}

func q4SysextProfile(t *testing.T) []byte {
	t.Helper()
	raw, err := plist.Marshal(map[string]any{"PayloadType": "Configuration", "PayloadVersion": 1, "PayloadIdentifier": "app.example.q4-sysext", "PayloadUUID": "22222222-2222-4222-8222-222222222222", "PayloadDisplayName": "System extensions", "PayloadContent": []any{map[string]any{"PayloadType": "com.apple.system-extension-policy", "PayloadVersion": 1, "PayloadIdentifier": "app.example.q4-sysext.payload", "PayloadUUID": "11111111-1111-4111-8111-111111111111", "AllowedSystemExtensions": map[string]any{"TEAMFIXTURE": []any{"app.example.extension"}}}}})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}
func TestQ4SystemExtensionsSourceDocumentTransaction(t *testing.T) {
	t.Parallel()
	h := layerHarness(t)
	ctx := context.Background()
	session := layerSession(t, h, "operator")
	enrolment := layerEnrolment(t, h)
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES($1,8191)`, enrolment); err != nil {
		t.Fatal(err)
	}
	validator, err := profiles.NewValidator(1 << 20)
	if err != nil {
		t.Fatal(err)
	}
	adapter := NewAuthoring(h.ApplicationPool(), validator, nil)
	document := uuid.New()
	finish := func(tx pgx.Tx, delivery profiles.Delivery, replay bool) error {
		if replay {
			return nil
		}
		_, err := tx.Exec(ctx, `INSERT INTO mdm_profile_documents(id,enrolment_id,layer_assignment_id,profile_identifier,profile_uuid,payload_uuid,editor_kind) VALUES($1,$2,$3,$4,$5,$6,'sysext')`, document, enrolment, delivery.LayerAssignmentID, delivery.ProfileIdentifier, delivery.ProfileUUID, "11111111-1111-4111-8111-111111111111")
		return err
	}
	raw := q4SysextProfile(t)
	first, err := adapter.UpsertProfile(ctx, session, enrolment.String(), raw, "editor_sysext", "q4-sysext-create-key", "", finish)
	if err != nil {
		t.Fatal(err)
	}
	if first.Source != "editor_sysext" || first.LayerAssignmentID == "" || first.LayerRevision != 1 {
		t.Fatalf("delivery=%#v", first)
	}
	var source, kind string
	var revisions, commands int
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT profile.source,document.editor_kind,(SELECT count(*) FROM mdm_layer_assignment_revisions WHERE assignment_id=document.layer_assignment_id),(SELECT count(*) FROM mdm_commands) FROM mdm_profile_documents document JOIN mdm_layer_assignment_revisions revision ON revision.assignment_id=document.layer_assignment_id JOIN mdm_profiles profile ON profile.id=revision.profile_id WHERE document.id=$1`, document).Scan(&source, &kind, &revisions, &commands); err != nil || source != "editor_sysext" || kind != "sysext" || revisions != 1 || commands != 0 {
		t.Fatalf("persisted source=%s kind=%s revisions=%d commands=%d err=%v", source, kind, revisions, commands, err)
	}
	replay, err := adapter.UpsertProfile(ctx, session, enrolment.String(), raw, "editor_sysext", "q4-sysext-create-key", "", finish)
	if err != nil || replay.LayerRevision != 1 {
		t.Fatalf("replay=%#v err=%v", replay, err)
	}
	for _, source := range []string{"raw_upload", "editor_pppc"} {
		if _, err := adapter.UpsertProfile(ctx, session, enrolment.String(), raw, source, "q4-sysext-collision-"+source, "", nil); !errors.Is(err, profiles.ErrConflict) {
			t.Fatalf("source=%s collision=%v", source, err)
		}
	}
	if _, err := adapter.UpsertProfile(ctx, session, enrolment.String(), q4Profile(), "editor_sysext", "q4-sysext-wrong-payload-key", "", nil); !errors.Is(err, profiles.ErrInvalidProfile) {
		t.Fatalf("wrong payload source admission=%v", err)
	}
	auditor := layerSession(t, h, "auditor")
	if _, err := adapter.UpsertProfile(ctx, auditor, enrolment.String(), raw, "editor_sysext", "q4-sysext-auditor-key", "", nil); !errors.Is(err, profiles.ErrForbidden) {
		t.Fatalf("auditor=%v", err)
	}
	var after int
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_layer_assignment_revisions`).Scan(&after); err != nil || after != 1 {
		t.Fatalf("refusals changed revisions=%d err=%v", after, err)
	}
}

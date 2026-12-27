package layercompose

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/apitoken"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiles"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/micromdm/plist"
)

func q4Profile() []byte {
	return []byte(`<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>PayloadType</key><string>Configuration</string><key>PayloadVersion</key><integer>1</integer>
<key>PayloadIdentifier</key><string>com.example.layer-adapter</string>
<key>PayloadUUID</key><string>aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa</string>
<key>PayloadDisplayName</key><string>Adapter profile</string>
<key>PayloadContent</key><array><dict>
<key>PayloadType</key><string>com.apple.TCC.configuration-profile-policy</string>
<key>PayloadVersion</key><integer>1</integer><key>PayloadIdentifier</key><string>com.example.layer-adapter.payload</string>
<key>PayloadUUID</key><string>bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb</string>
<key>Services</key><dict><key>AddressBook</key><array><dict><key>Identifier</key><string>com.example.app</string><key>IdentifierType</key><string>bundleID</string><key>CodeRequirement</key><string>identifier com.example.app</string><key>Authorization</key><string>Allow</string></dict></array></dict>
</dict></array></dict></plist>`)
}

func TestQ4RawUploadRejectsInvalidDisplayNameBeforeWriting(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, displayName string
	}{
		{"missing", ""},
		{"empty", "<key>PayloadDisplayName</key><string></string>"},
		{"too long", "<key>PayloadDisplayName</key><string>" + strings.Repeat("x", 1025) + "</string>"},
	} {
		t.Run(tc.name, func(t *testing.T) {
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
			adapter := NewAuthoring(h.ApplicationPool(), validator, nil)
			raw := []byte(strings.Replace(string(q4Profile()), "<key>PayloadDisplayName</key><string>Adapter profile</string>", tc.displayName, 1))
			_, err = adapter.UpsertProfile(ctx, operator, enrolment.String(), raw, "raw_upload", "q4-invalid-display-name-1", "", nil)
			if !errors.Is(err, profiles.ErrInvalidProfile) {
				t.Fatalf("invalid display name: want ErrInvalidProfile, got %v", err)
			}
			var profilesCount, assignments, revisions, triggers int
			if err := h.ApplicationPool().QueryRow(ctx, `SELECT (SELECT count(*) FROM mdm_profiles), (SELECT count(*) FROM mdm_layer_assignments), (SELECT count(*) FROM mdm_layer_assignment_revisions), (SELECT count(*) FROM mdm_layer_triggers)`).Scan(&profilesCount, &assignments, &revisions, &triggers); err != nil {
				t.Fatal(err)
			}
			if profilesCount != 0 || assignments != 0 || revisions != 0 || triggers != 0 {
				t.Fatalf("invalid upload wrote profiles=%d assignments=%d revisions=%d triggers=%d", profilesCount, assignments, revisions, triggers)
			}
		})
	}
}

func TestQ4AdapterUploadReviseRetractAndReplay(t *testing.T) {
	t.Parallel()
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
	service, err := profiles.NewService(profiles.NewPostgresStore(h.ApplicationPool(), audit.NewPostgresAppender()), validator)
	if err != nil {
		t.Fatal(err)
	}
	service.SetLayerAdapter(NewAuthoring(h.ApplicationPool(), validator, nil))
	raw := q4Profile()
	first, err := service.Upload(ctx, operator, enrolment.String(), raw, "q4-adapter-upload-1")
	if err != nil {
		t.Fatal(err)
	}
	if first.State != "evaluation_pending" || first.LayerAssignmentID == "" || first.LayerRevision != 1 || first.CommandUUID != "" {
		t.Fatalf("first upload %#v", first)
	}
	changed := []byte(strings.ReplaceAll(string(raw), "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", "cccccccc-cccc-4ccc-8ccc-cccccccccccc"))
	second, err := service.Upload(ctx, operator, enrolment.String(), changed, "q4-adapter-upload-2")
	if err != nil {
		t.Fatal(err)
	}
	if second.LayerAssignmentID != first.LayerAssignmentID || second.LayerRevision != 2 {
		t.Fatalf("second upload %#v", second)
	}
	replayed, err := service.Upload(ctx, operator, enrolment.String(), raw, "q4-adapter-upload-1")
	if err != nil || replayed.LayerAssignmentID != first.LayerAssignmentID || replayed.LayerRevision != first.LayerRevision || !replayed.RequestedAt.Equal(first.RequestedAt) {
		t.Fatalf("upload replay %#v first %#v err %v", replayed, first, err)
	}
	removed, err := service.Remove(ctx, operator, enrolment.String(), first.ProfileIdentifier, "q4-adapter-remove-1")
	if err != nil || removed.State != "evaluation_pending" || removed.LayerAssignmentID != first.LayerAssignmentID || removed.LayerRevision != 3 || removed.CommandUUID != "" {
		t.Fatalf("removal %#v err %v", removed, err)
	}
	removeReplay, err := service.Remove(ctx, operator, enrolment.String(), first.ProfileIdentifier, "q4-adapter-remove-1")
	if err != nil || removeReplay.LayerRevision != removed.LayerRevision || removeReplay.LayerAssignmentID != removed.LayerAssignmentID {
		t.Fatalf("removal replay %#v err %v", removeReplay, err)
	}
	if _, err := service.Remove(ctx, operator, enrolment.String(), first.ProfileIdentifier, "q4-adapter-remove-2"); !errors.Is(err, profiles.ErrForbidden) {
		t.Fatalf("new-key removal after retraction: %v", err)
	}
	var assignments, commands, revisions int
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT (SELECT count(*) FROM mdm_profile_assignments),(SELECT count(*) FROM mdm_commands),(SELECT count(*) FROM mdm_layer_assignment_revisions WHERE assignment_id=$1)`, first.LayerAssignmentID).Scan(&assignments, &commands, &revisions); err != nil {
		t.Fatal(err)
	}
	if assignments != 0 || commands != 0 || revisions != 3 {
		t.Fatalf("direct assignments=%d commands=%d revisions=%d", assignments, commands, revisions)
	}
	if _, err := service.Upload(ctx, operator, enrolment.String(), changed, "q4-adapter-upload-1"); !errors.Is(err, profiles.ErrConflict) {
		t.Fatalf("changed replay: %v", err)
	}
}

func TestQ4RemovalDoesNotRetractChangedIdentity(t *testing.T) {
	t.Parallel()
	h := layerHarness(t)
	ctx := context.Background()
	writer := layerSession(t, h, "admin")
	enrolment := layerEnrolment(t, h)
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES($1,8191)`, enrolment); err != nil {
		t.Fatal(err)
	}
	validator, err := profiles.NewValidator(1 << 20)
	if err != nil {
		t.Fatal(err)
	}
	adapter := NewAuthoring(h.ApplicationPool(), validator, nil)
	first, err := adapter.UpsertProfile(ctx, writer, enrolment.String(), q4Profile(), "raw_upload", "q4-identity-a-key", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	assignmentID, err := uuid.Parse(first.LayerAssignmentID)
	if err != nil {
		t.Fatal(err)
	}
	changed := []byte(strings.ReplaceAll(string(q4Profile()), "com.example.layer-adapter", "com.example.layer-changed"))
	if _, err := adapter.Revise(ctx, writer, assignmentID, RevisionInput{State: "claim", ProfileRaw: changed}, "q4-identity-b-key"); err != nil {
		t.Fatal(err)
	}
	_, found, err := adapter.RetractProfile(ctx, writer, enrolment.String(), first.ProfileIdentifier, "q4-remove-old-identity")
	if err != nil || found {
		t.Fatalf("historical identifier retracted current claim: found=%v err=%v", found, err)
	}
	var current int64
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT current_revision FROM mdm_layer_assignments WHERE id=$1`, assignmentID).Scan(&current); err != nil || current != 2 {
		t.Fatalf("current revision=%d err=%v", current, err)
	}
}

func TestQ4RemovalRefusesHistoricalReservedProfile(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name       string
		identifier string
		payload    string
	}{
		{name: "reserved identifier", identifier: "app.brewmdm.enrollment"},
		{name: "patcher identifier", identifier: profiles.ThirdPartyPatcherIdentifierPrefix + "preferences"},
		{name: "MDM payload", payload: "com.apple.mdm"},
		{name: "SCEP payload", payload: "com.apple.security.scep"},
	} {
		t.Run(tc.name, func(t *testing.T) {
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
			adapter := NewAuthoring(h.ApplicationPool(), validator, nil)
			first, err := adapter.UpsertProfile(ctx, operator, enrolment.String(), q4Profile(), "raw_upload", "q4-reserved-seed-key", "", nil)
			if err != nil {
				t.Fatal(err)
			}
			assignmentID, err := uuid.Parse(first.LayerAssignmentID)
			if err != nil {
				t.Fatal(err)
			}
			identifier := first.ProfileIdentifier
			if tc.identifier != "" {
				identifier = tc.identifier
				// A historical row predates its library revision, which pins the
				// identifier it was numbered under.
				if _, err := h.MigrationPool().Exec(ctx, `DELETE FROM mdm_profile_library_revisions WHERE profile_id=(SELECT profile_id FROM mdm_layer_assignment_revisions WHERE assignment_id=$1 AND revision=1)`, assignmentID); err != nil {
					t.Fatal(err)
				}
				if _, err := h.MigrationPool().Exec(ctx, `UPDATE mdm_profiles SET profile_identifier=$2 WHERE id=(SELECT profile_id FROM mdm_layer_assignment_revisions WHERE assignment_id=$1 AND revision=1)`, assignmentID, identifier); err != nil {
					t.Fatal(err)
				}
			}
			if tc.payload != "" {
				if _, err := h.MigrationPool().Exec(ctx, `UPDATE mdm_profiles SET payload_types=ARRAY[$2]::text[] WHERE id=(SELECT profile_id FROM mdm_layer_assignment_revisions WHERE assignment_id=$1 AND revision=1)`, assignmentID, tc.payload); err != nil {
					t.Fatal(err)
				}
			}
			_, found, err := adapter.RetractProfile(ctx, operator, enrolment.String(), identifier, "q4-reserved-retract-key")
			if !errors.Is(err, profiles.ErrInvalidDelivery) || found {
				t.Fatalf("historical reserved layer claim: found=%t err=%v", found, err)
			}
			var current int64
			if err := h.ApplicationPool().QueryRow(ctx, `SELECT current_revision FROM mdm_layer_assignments WHERE id=$1`, assignmentID).Scan(&current); err != nil || current != 1 {
				t.Fatalf("current revision=%d err=%v", current, err)
			}
		})
	}
}

func TestQ4UpsertRefusesHistoricalReservedCurrentProfile(t *testing.T) {
	t.Parallel()
	for _, payloadType := range []string{"com.apple.mdm", "com.apple.security.scep"} {
		for _, source := range []string{"raw_upload", "editor_pppc"} {
			t.Run(payloadType+"/"+source, func(t *testing.T) {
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
				service, err := profiles.NewService(profiles.NewPostgresStore(h.ApplicationPool(), audit.NewPostgresAppender()), validator)
				if err != nil {
					t.Fatal(err)
				}
				service.SetLayerAdapter(NewAuthoring(h.ApplicationPool(), validator, nil))
				var assignmentID string
				var replay, fresh func(string) error
				if source == "raw_upload" {
					const key = "q4-reserved-upsert-raw-key"
					first, err := service.Upload(ctx, operator, enrolment.String(), q4Profile(), key)
					if err != nil {
						t.Fatal(err)
					}
					assignmentID = first.LayerAssignmentID
					replay = func(key string) error {
						_, err := service.Upload(ctx, operator, enrolment.String(), q4Profile(), key)
						return err
					}
					fresh = replay
				} else {
					const key = "q4-reserved-upsert-editor-key"
					request := profiles.PPPCEditorSaveRequest{EnrolmentID: enrolment.String(), DisplayName: "Privacy", ProfileIdentifier: "com.example.layer-editor", Payload: []byte(`{"Services":{"AddressBook":[{"Identifier":"com.example.app","IdentifierType":"bundleID","CodeRequirement":"identifier com.example.app","Authorization":"Allow"}]}}`)}
					first, err := service.SavePPPCEditor(ctx, operator, request, key)
					if err != nil {
						t.Fatal(err)
					}
					assignmentID = first.Assignment.LayerAssignmentID
					replay = func(key string) error { _, err := service.SavePPPCEditor(ctx, operator, request, key); return err }
					freshRequest := request
					freshRequest.DocumentID = first.Document.ID
					fresh = func(key string) error { _, err := service.SavePPPCEditor(ctx, operator, freshRequest, key); return err }
				}
				if _, err := h.MigrationPool().Exec(ctx, `UPDATE mdm_profiles SET payload_types=ARRAY[$2]::text[] WHERE id=(SELECT profile_id FROM mdm_layer_assignment_revisions WHERE assignment_id=$1 AND revision=1)`, assignmentID, payloadType); err != nil {
					t.Fatal(err)
				}
				before := q4RowSnapshot(t, h, assignmentID)
				key := "q4-reserved-upsert-raw-key"
				if source == "editor_pppc" {
					key = "q4-reserved-upsert-editor-key"
				}
				if err := replay(key); !errors.Is(err, profiles.ErrInvalidDelivery) {
					t.Fatalf("historical reserved receipt replay: %v", err)
				}
				if err := fresh(key + "-new"); !errors.Is(err, profiles.ErrInvalidDelivery) {
					t.Fatalf("historical reserved fresh write: %v", err)
				}
				if after := q4RowSnapshot(t, h, assignmentID); after != before {
					t.Fatalf("refusal changed rows: before=%v after=%v", before, after)
				}
			})
		}
	}
}

func TestQ4UpsertRefusesHistoricalReservedAbsentClaim(t *testing.T) {
	t.Parallel()
	for _, source := range []string{"raw_upload", "editor_pppc"} {
		t.Run(source, func(t *testing.T) {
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
			service, err := profiles.NewService(profiles.NewPostgresStore(h.ApplicationPool(), audit.NewPostgresAppender()), validator)
			if err != nil {
				t.Fatal(err)
			}
			service.SetLayerAdapter(NewAuthoring(h.ApplicationPool(), validator, nil))
			var assignmentID string
			var replay, fresh func(string) error
			key := "q4-reserved-absent-raw-key"
			if source == "raw_upload" {
				first, err := service.Upload(ctx, operator, enrolment.String(), q4Profile(), key)
				if err != nil {
					t.Fatal(err)
				}
				assignmentID = first.LayerAssignmentID
				replay = func(key string) error {
					_, err := service.Upload(ctx, operator, enrolment.String(), q4Profile(), key)
					return err
				}
				fresh = replay
			} else {
				key = "q4-reserved-absent-editor-key"
				request := profiles.PPPCEditorSaveRequest{EnrolmentID: enrolment.String(), DisplayName: "Privacy", ProfileIdentifier: "com.example.layer-editor", Payload: []byte(`{"Services":{"AddressBook":[{"Identifier":"com.example.app","IdentifierType":"bundleID","CodeRequirement":"identifier com.example.app","Authorization":"Allow"}]}}`)}
				first, err := service.SavePPPCEditor(ctx, operator, request, key)
				if err != nil {
					t.Fatal(err)
				}
				assignmentID = first.Assignment.LayerAssignmentID
				replay = func(key string) error { _, err := service.SavePPPCEditor(ctx, operator, request, key); return err }
				freshRequest := request
				freshRequest.DocumentID = first.Document.ID
				fresh = func(key string) error { _, err := service.SavePPPCEditor(ctx, operator, freshRequest, key); return err }
			}
			if _, err := h.MigrationPool().Exec(ctx, `UPDATE mdm_layer_assignment_revisions SET profile_id=NULL,absent_keys=ARRAY['opaque/profile/app.brewmdm.enrollment']::text[] WHERE assignment_id=$1 AND revision=1`, assignmentID); err != nil {
				t.Fatal(err)
			}
			before := q4RowSnapshot(t, h, assignmentID)
			if before.currentRevision != 1 || before.profileID != "" || before.absentKeys != "opaque/profile/app.brewmdm.enrollment" {
				t.Fatalf("historical claim setup: %+v", before)
			}
			for _, attempt := range []struct {
				name string
				call func(string) error
				key  string
			}{{"fresh", fresh, key + "-new"}, {"replay", replay, key}} {
				if err := attempt.call(attempt.key); !errors.Is(err, profiles.ErrConflict) {
					after := q4RowSnapshot(t, h, assignmentID)
					t.Fatalf("%s accepted historical reserved absent claim: err=%v before=%+v after=%+v", attempt.name, err, before, after)
				}
				if after := q4RowSnapshot(t, h, assignmentID); after != before {
					t.Fatalf("%s refusal changed rows: before=%+v after=%+v", attempt.name, before, after)
				}
			}
		})
	}
}

func TestQ4ServiceRemoveRefusesHistoricalReservedAbsentClaim(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, key   string
		fallback    bool
		profileNull bool
		wantSuccess bool
	}{
		{"deterministic enrolment", "opaque/profile/app.brewmdm.enrollment", false, false, false},
		{"fallback layer namespace", "opaque/profile/com.brewmdm.layer.internal", true, false, false},
		{"fallback profile namespace", "opaque/profile/com.brewmdm.profile.internal", true, false, false},
		{"fallback service-certificate absence still retracts", "opaque/profile/com.brewmdm.service-cert.lab-network", true, false, true},
		{"fallback patcher namespace", "opaque/profile/com.brewmdm.third-party-patcher.preferences", true, false, false},
		{"mixed absent keys", "opaque/profile/app.brewmdm.enrollment", true, false, false},
		{"encoded reserved key", "opaque/profile/%61pp.brewmdm.enrollment", true, false, false},
		{"null profile reserved key", "opaque/profile/app.brewmdm.enrollment", true, true, false},
		{"benign mixed claim", "opaque/profile/com.example.absent", true, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := layerHarness(t)
			ctx := context.Background()
			writer := layerSession(t, h, "operator")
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
			adapter := NewAuthoring(h.ApplicationPool(), validator, nil)
			service.SetLayerAdapter(adapter)
			var assignmentID string
			if tc.fallback {
				created, err := adapter.Create(ctx, writer, AssignmentInput{SelectorKind: "device", EnrolmentID: enrolment, DisplayName: "Historical profile", ProfileRaw: q4Profile()}, "q4-remove-fallback-create")
				if err != nil {
					t.Fatal(err)
				}
				assignmentID = created.AssignmentID.String()
			} else {
				created, err := service.Upload(ctx, writer, enrolment.String(), q4Profile(), "q4-remove-deterministic-create")
				if err != nil {
					t.Fatal(err)
				}
				assignmentID = created.LayerAssignmentID
			}
			keys := []string{tc.key}
			if tc.name == "mixed absent keys" {
				keys = append([]string{"opaque/profile/com.example.other"}, keys...)
			}
			if _, err := h.MigrationPool().Exec(ctx, `UPDATE mdm_layer_assignment_revisions SET absent_keys=$2 WHERE assignment_id=$1 AND revision=1`, assignmentID, keys); err != nil {
				t.Fatal(err)
			}
			if tc.profileNull {
				if _, err := h.MigrationPool().Exec(ctx, `UPDATE mdm_layer_assignment_revisions SET profile_id=NULL WHERE assignment_id=$1 AND revision=1`, assignmentID); err != nil {
					t.Fatal(err)
				}
			}
			before := q4RowSnapshot(t, h, assignmentID)
			removed, err := service.Remove(ctx, writer, enrolment.String(), "com.example.layer-adapter", "q4-remove-historical-reserved")
			if tc.wantSuccess {
				if err != nil || removed.LayerRevision != 2 || removed.CommandUUID != "" {
					t.Fatalf("benign mixed removal = %#v, %v", removed, err)
				}
				return
			}
			if tc.profileNull && !errors.Is(err, profiles.ErrForbidden) {
				t.Fatalf("null-profile fallback = %v", err)
			} else if !tc.profileNull && !errors.Is(err, profiles.ErrConflict) {
				t.Fatalf("reserved claim removal = %v", err)
			}
			if after := q4RowSnapshot(t, h, assignmentID); after != before {
				t.Fatalf("removal changed rows: before=%+v after=%+v", before, after)
			}
		})
	}
}

type q4Snapshot struct {
	counts          [8]int
	currentRevision int64
	profileID       string
	identifier      string
	payloadTypes    string
	absentKeys      string
}

func q4RowSnapshot(t *testing.T, h *testdb.Harness, assignmentID string) q4Snapshot {
	t.Helper()
	var snapshot q4Snapshot
	ctx := context.Background()
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT (SELECT count(*) FROM mdm_profiles), (SELECT count(*) FROM mdm_layer_assignment_revisions WHERE assignment_id=$1), (SELECT count(*) FROM mdm_layer_triggers), (SELECT count(*) FROM mdm_profile_documents), (SELECT count(*) FROM mdm_profile_document_revisions), (SELECT count(*) FROM mdm_profile_intent_receipts), (SELECT count(*) FROM mdm_commands), (SELECT count(*) FROM mdm_enrolment_queue)`, assignmentID).Scan(&snapshot.counts[0], &snapshot.counts[1], &snapshot.counts[2], &snapshot.counts[3], &snapshot.counts[4], &snapshot.counts[5], &snapshot.counts[6], &snapshot.counts[7]); err != nil {
		t.Fatal(err)
	}
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT assignment.current_revision, COALESCE(revision.profile_id::text,''), COALESCE(profile.profile_identifier,''), COALESCE(array_to_string(profile.payload_types, ','),''), COALESCE(array_to_string(revision.absent_keys, ','),'') FROM mdm_layer_assignments assignment JOIN mdm_layer_assignment_revisions revision ON revision.assignment_id=assignment.id AND revision.revision=assignment.current_revision LEFT JOIN mdm_profiles profile ON profile.id=revision.profile_id WHERE assignment.id=$1`, assignmentID).Scan(&snapshot.currentRevision, &snapshot.profileID, &snapshot.identifier, &snapshot.payloadTypes, &snapshot.absentKeys); err != nil {
		t.Fatal(err)
	}
	return snapshot
}

func TestQ4EditorSaveLinksLayerDocumentAtomically(t *testing.T) {
	t.Parallel()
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
	service, err := profiles.NewService(profiles.NewPostgresStore(h.ApplicationPool(), audit.NewPostgresAppender()), validator)
	if err != nil {
		t.Fatal(err)
	}
	service.SetLayerAdapter(NewAuthoring(h.ApplicationPool(), validator, nil))
	request := profiles.PPPCEditorSaveRequest{EnrolmentID: enrolment.String(), DisplayName: "Privacy", ProfileIdentifier: "com.example.layer-editor", Payload: []byte(`{"Services":{"AddressBook":[{"Identifier":"com.example.app","IdentifierType":"bundleID","CodeRequirement":"identifier com.example.app","Authorization":"Allow"}]}}`)}
	first, err := service.SavePPPCEditor(ctx, operator, request, "q4-editor-create-key")
	if err != nil {
		t.Fatal(err)
	}
	if first.Assignment.State != "evaluation_pending" || first.Assignment.LayerAssignmentID == "" || first.Assignment.LayerRevision != 1 || first.Assignment.CommandUUID != "" || first.Document.ID == "" {
		t.Fatalf("first editor %#v", first)
	}
	var direct, layer int
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT count(assignment_id),count(layer_assignment_id) FROM mdm_profile_documents WHERE id=$1`, first.Document.ID).Scan(&direct, &layer); err != nil || direct != 0 || layer != 1 {
		t.Fatalf("document links direct=%d layer=%d err=%v", direct, layer, err)
	}
	request.DocumentID = first.Document.ID
	request.DisplayName = "Privacy revision"
	second, err := service.SavePPPCEditor(ctx, operator, request, "q4-editor-revise-key")
	if err != nil || second.Assignment.LayerRevision != 2 || second.Assignment.LayerAssignmentID != first.Assignment.LayerAssignmentID || second.Document.RevisionID == first.Document.RevisionID {
		t.Fatalf("revised editor %#v err %v", second, err)
	}
	read, err := service.GetPPPCEditor(ctx, operator, first.Document.ID)
	if err != nil || read.RevisionID != second.Document.RevisionID {
		t.Fatalf("editor read %#v err %v", read, err)
	}
	listed, err := service.ListForEnrolment(ctx, operator, enrolment.String())
	if err != nil || len(listed) != 1 || listed[0].LayerAssignmentID != first.Assignment.LayerAssignmentID || listed[0].DocumentID != first.Document.ID || listed[0].LayerRevision != 2 {
		t.Fatalf("layer-linked profile list %#v err %v", listed, err)
	}
	var commands, directAssignments int
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT (SELECT count(*) FROM mdm_commands),(SELECT count(*) FROM mdm_profile_assignments)`).Scan(&commands, &directAssignments); err != nil || commands != 0 || directAssignments != 0 {
		t.Fatalf("direct effects commands=%d assignments=%d err=%v", commands, directAssignments, err)
	}
}

func TestQ4AdapterHistoricalDirectRowUsesDirectRemoval(t *testing.T) {
	t.Parallel()
	h := layerHarness(t)
	ctx := context.Background()
	owner := layerSession(t, h, "owner")
	operator := layerSession(t, h, "operator")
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
	raw := q4Profile()
	direct, err := service.Upload(ctx, owner, enrolment.String(), raw, "q4-historical-direct-upload")
	if err != nil || direct.AssignmentID == "" {
		t.Fatalf("direct seed %#v err %v", direct, err)
	}
	service.SetLayerAdapter(NewAuthoring(h.ApplicationPool(), validator, nil))
	if _, err := service.Upload(ctx, operator, enrolment.String(), raw, "q4-historical-layer-upload"); !errors.Is(err, profiles.ErrConflict) {
		t.Fatalf("nonterminal direct collision: %v", err)
	}
	removed, err := service.Remove(ctx, operator, enrolment.String(), direct.ProfileIdentifier, "q4-historical-operator-remove")
	if err != nil || removed.LayerAssignmentID != "" || removed.CommandUUID == "" {
		t.Fatalf("direct removal %#v err %v", removed, err)
	}
	var layerAssignments int
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_layer_assignments`).Scan(&layerAssignments); err != nil || layerAssignments != 0 {
		t.Fatalf("unexpected layer assignment count %d err %v", layerAssignments, err)
	}
}

func TestQ4PatcherRemovalRequiresHistoricalDirectAssignment(t *testing.T) {
	t.Parallel()
	h := layerHarness(t)
	ctx := t.Context()
	operator, owner := layerSession(t, h, "operator"), layerSession(t, h, "owner")
	assigned, unassigned := layerEnrolment(t, h), layerEnrolment(t, h)
	pool := h.ApplicationPool()
	if _, err := pool.Exec(ctx, `INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES($1,8191),($2,8191)`, assigned, unassigned); err != nil {
		t.Fatal(err)
	}
	validator, err := profiles.NewValidator(1 << 20)
	if err != nil {
		t.Fatal(err)
	}
	service, err := profiles.NewService(profiles.NewPostgresStore(pool, audit.NewPostgresAppender()), validator)
	if err != nil {
		t.Fatal(err)
	}
	service.SetLayerAdapter(NewAuthoring(pool, validator, nil))

	// Seed the historical direct state only. New authoring may not claim this
	// identifier. No worker connects to these synthetic targets.
	const identifier = profiles.ThirdPartyPatcherIdentifierPrefix + "preferences"
	raw := []byte(strings.ReplaceAll(string(q4Profile()), "com.example.layer-adapter", identifier))
	profileID, assignmentID := uuid.New(), uuid.New()
	digest := sha256.Sum256(raw)
	if _, err := pool.Exec(ctx, `INSERT INTO mdm_profiles(id,profile_identifier,profile_uuid,display_name,raw_profile,raw_sha256,payload_types,source)
VALUES ($1,$2,'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa','Adapter profile',$3,$4,ARRAY['com.apple.TCC.configuration-profile-policy'],'raw_upload')`, profileID, identifier, raw, digest[:]); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO mdm_profile_assignments(id,enrolment_id,profile_identifier,owner,desired_profile_id,effective_profile_id,desired_present,desired_route,effective_route,route_reason,route_input_digest,generation,transition_state)
VALUES ($1,$2,$3,'direct',$4,$4,true,'imperative','imperative','imperative_below_product_floor',$5,1,'effective')`, assignmentID, assigned, identifier, profileID, digest[:]); err != nil {
		t.Fatal(err)
	}

	removed, err := service.Remove(ctx, operator, assigned.String(), identifier, "q4-patcher-historical-removal")
	if err != nil || removed.LayerAssignmentID != "" || removed.CommandUUID == "" || removed.State != "imperative_remove_pending" {
		t.Fatalf("historical direct removal: %#v err=%v", removed, err)
	}
	var recorded bool
	if err := pool.QueryRow(ctx, `SELECT EXISTS (
 SELECT 1 FROM mdm_profile_assignments a
 JOIN mdm_profile_intent_receipts r ON r.id=a.authority_receipt_id AND r.assignment_id=a.id AND r.generation=a.generation
 JOIN mdm_enrolment_queue q ON q.enrolment_id=a.enrolment_id
 JOIN mdm_commands c ON c.id=q.command_id
 WHERE a.id=$1 AND a.owner='direct' AND a.generation=2 AND NOT a.desired_present
   AND r.actor_user_id=$2 AND r.actor_session_id=$3 AND r.authority='operations.create' AND NOT r.desired_present
   AND c.command_uuid=$4 AND c.request_type='RemoveProfile' AND q.state='queued')`,
		assignmentID, operator.UserID, operator.ID, removed.CommandUUID).Scan(&recorded); err != nil || !recorded {
		t.Fatalf("direct withdrawal receipt and scoped queue entry: recorded=%t err=%v", recorded, err)
	}

	// An Owner can otherwise take the no-assignment fallback. The same
	// identifier on a different target cannot borrow the direct assignment.
	if _, err := service.Remove(ctx, owner, unassigned.String(), identifier, "q4-patcher-unassigned-removal"); !errors.Is(err, profiles.ErrForbidden) {
		t.Fatalf("unassigned producer identifier removal: %v", err)
	}
	var commands, queued, intents, fallback int
	if err := pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM mdm_commands), (SELECT count(*) FROM mdm_enrolment_queue),
 (SELECT count(*) FROM mdm_profile_intent_receipts), (SELECT count(*) FROM mdm_profile_removal_receipts)`).Scan(&commands, &queued, &intents, &fallback); err != nil || commands != 1 || queued != 1 || intents != 1 || fallback != 0 {
		t.Fatalf("removal effects: commands=%d queue=%d intents=%d fallback=%d err=%v", commands, queued, intents, fallback, err)
	}
}

func TestDelegatedProfileDeliveryReusesCurrentOwnerSource(t *testing.T) {
	t.Parallel()
	h := layerHarness(t)
	ctx := t.Context()
	owner := layerSession(t, h, "owner")
	source, target := layerEnrolment(t, h), layerEnrolment(t, h)
	for _, id := range []uuid.UUID{source, target} {
		if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES($1,8191)`, id); err != nil {
			t.Fatal(err)
		}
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
	tokens, err := apitoken.NewService(h.ApplicationPool())
	if err != nil {
		t.Fatal(err)
	}
	minted, err := tokens.Mint(ctx, owner, apitoken.MintInput{Name: "profile fixture", Scopes: []apitoken.Scope{apitoken.AgentOperations}, ExpiresAt: time.Now().Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	actor, err := tokens.AdmitAgent(ctx, minted.Secret, "POST /api/v1/mdm/profiles")
	if err != nil {
		t.Fatal(err)
	}
	session := auth.Session{UserID: actor.MintedByUserID, AgentGrant: &auth.AgentGrant{TokenID: uuid.MustParse(actor.TokenID), UseID: actor.UseID, Capability: authz.OperationsCreate}}
	raw := q4Profile()
	if _, err := service.Upload(ctx, owner, source.String(), raw, "human-profile-source-key"); err != nil {
		t.Fatal(err)
	}
	if _, err := service.Upload(ctx, session, source.String(), raw, "reuse-approved-source-key"); err != nil {
		t.Fatal(err)
	}
	if _, err := service.Upload(ctx, session, target.String(), raw, "reuse-approved-source-key"); !errors.Is(err, profiles.ErrConflict) {
		t.Fatalf("reused no-op key for another target: %v", err)
	}
	delivery, err := service.Upload(ctx, session, target.String(), raw, "delegate-delivery-key")
	if err != nil {
		t.Fatal(err)
	}
	replay, err := service.Upload(ctx, session, target.String(), raw, "delegate-delivery-key")
	if err != nil || replay.LayerRevision != delivery.LayerRevision {
		t.Fatalf("profile replay: %v", err)
	}
	var use uuid.UUID
	err = h.ApplicationPool().QueryRow(ctx, `SELECT agent_use_id FROM mdm_layer_assignment_revisions WHERE assignment_id=$1 AND revision=$2 AND actor_session_id IS NULL`, delivery.LayerAssignmentID, delivery.LayerRevision).Scan(&use)
	if err != nil || use != actor.UseID {
		t.Fatalf("profile audit link: %v", err)
	}
}

func TestDelegatedProfileDeliveryAndReplacement(t *testing.T) {
	t.Parallel()
	for _, layered := range []bool{false, true} {
		t.Run(fmt.Sprintf("layered-%t", layered), func(t *testing.T) {
			h := layerHarness(t)
			ctx := t.Context()
			owner := layerSession(t, h, "owner")
			target, other := layerEnrolment(t, h), layerEnrolment(t, h)
			for _, id := range []uuid.UUID{target, other} {
				if _, err := h.ApplicationPool().Exec(ctx, "INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES($1,8191)", id); err != nil {
					t.Fatal(err)
				}
			}
			raw := q4Profile()
			replacement := []byte(strings.ReplaceAll(string(raw), "com.example.app", "com.example.replacement"))
			validator, err := profiles.NewValidator(1 << 20)
			if err != nil {
				t.Fatal(err)
			}
			service, err := profiles.NewService(profiles.NewPostgresStore(h.ApplicationPool(), audit.NewPostgresAppender(), profiles.RoutingConfig{}), validator)
			if err != nil {
				t.Fatal(err)
			}
			if layered {
				service.SetLayerAdapter(NewAuthoring(h.ApplicationPool(), validator, nil))
			}
			tokens, err := apitoken.NewService(h.ApplicationPool())
			if err != nil {
				t.Fatal(err)
			}
			minted, err := tokens.Mint(ctx, owner, apitoken.MintInput{Name: "profile fixture", Scopes: []apitoken.Scope{apitoken.AgentOperations}, ExpiresAt: time.Now().Add(time.Hour)})
			if err != nil {
				t.Fatal(err)
			}
			actor, err := tokens.AdmitAgent(ctx, minted.Secret, "POST /api/v1/mdm/profiles")
			if err != nil {
				t.Fatal(err)
			}
			session := auth.Session{UserID: actor.MintedByUserID, AgentGrant: &auth.AgentGrant{TokenID: uuid.MustParse(actor.TokenID), UseID: actor.UseID, Capability: authz.OperationsCreate}}
			agentCtx := auth.WithAdmittedAgent(ctx, session)
			delivery, err := service.Upload(agentCtx, session, target.String(), raw, "first-profile-delivery")
			if err != nil {
				t.Fatal(err)
			}
			replay, err := service.Upload(agentCtx, session, target.String(), raw, "first-profile-delivery")
			if err != nil || replay.AssignmentID != delivery.AssignmentID || replay.LayerAssignmentID != delivery.LayerAssignmentID {
				t.Fatalf("replay: %v", err)
			}
			presentation, err := plist.Marshal(map[string]any{
				"PayloadType": "Configuration", "PayloadVersion": 1, "PayloadIdentifier": delivery.ProfileIdentifier,
				"PayloadUUID": delivery.ProfileUUID, "PayloadDisplayName": "Presentation profile", "PayloadScope": "System",
				"PayloadContent": []any{map[string]any{
					"PayloadType": "com.apple.notificationsettings", "PayloadVersion": 1,
					"PayloadIdentifier": "com.example.notifications.payload", "PayloadUUID": uuid.NewString(),
					"NotificationSettings": []any{map[string]any{"BundleIdentifier": "com.example.app", "NotificationsEnabled": true}},
				}},
			})
			if err != nil {
				t.Fatal(err)
			}
			replaced, err := service.Upload(agentCtx, session, target.String(), replacement, "approved-replacement-key")
			if err != nil {
				t.Fatalf("approved replacement: %v", err)
			}
			if replaced.ProfileID == delivery.ProfileID {
				t.Fatal("replacement reused the prior immutable profile")
			}
			if layered {
				if replaced.LayerAssignmentID != delivery.LayerAssignmentID || replaced.LayerRevision != delivery.LayerRevision+1 {
					t.Fatalf("replacement layer assignment: %+v", replaced)
				}
			} else if replaced.AssignmentID != delivery.AssignmentID || replaced.Generation != delivery.Generation+1 || replaced.CommandUUID == delivery.CommandUUID || replaced.CommandUUID == "" {
				t.Fatalf("replacement direct assignment: %+v", replaced)
			}
			if !layered {
				var state string
				if err := h.ApplicationPool().QueryRow(ctx, `SELECT queue.state FROM mdm_enrolment_queue queue JOIN mdm_profile_command_ownership ownership ON ownership.queue_id=queue.id WHERE ownership.command_uuid=$1`, delivery.CommandUUID).Scan(&state); err != nil || state != "parked" {
					t.Fatalf("superseded command state=%q err=%v", state, err)
				}
			}
			replay, err = service.Upload(agentCtx, session, target.String(), replacement, "approved-replacement-key")
			if err != nil || replay.ProfileID != replaced.ProfileID || replay.LayerRevision != replaced.LayerRevision || replay.Generation != replaced.Generation {
				t.Fatalf("replacement replay: %+v %v", replay, err)
			}
			var matches int
			query := "SELECT count(*) FROM mdm_profile_intent_receipts WHERE actor_user_id=$1 AND agent_use_id=$2 AND actor_session_id IS NULL"
			if layered {
				query = "SELECT count(*) FROM mdm_layer_assignment_revisions WHERE actor_user_id=$1 AND agent_use_id=$2 AND actor_session_id IS NULL"
			}
			if err := h.ApplicationPool().QueryRow(ctx, query, owner.UserID, actor.UseID).Scan(&matches); err != nil || matches != 2 {
				t.Fatalf("attribution rows=%d err=%v", matches, err)
			}
			anotherOwner := layerSession(t, h, "owner")
			anotherToken, err := tokens.Mint(ctx, anotherOwner, apitoken.MintInput{Name: "second profile fixture", Scopes: []apitoken.Scope{apitoken.AgentOperations}, ExpiresAt: time.Now().Add(time.Hour)})
			if err != nil {
				t.Fatal(err)
			}
			anotherActor, err := tokens.AdmitAgent(ctx, anotherToken.Secret, "POST /api/v1/mdm/profiles")
			if err != nil {
				t.Fatal(err)
			}
			anotherSession := auth.Session{UserID: anotherActor.MintedByUserID, AgentGrant: &auth.AgentGrant{TokenID: uuid.MustParse(anotherActor.TokenID), UseID: anotherActor.UseID, Capability: authz.OperationsCreate}}
			same, err := service.Upload(auth.WithAdmittedAgent(ctx, anotherSession), anotherSession, target.String(), replacement, "identical-profile-key")
			if err != nil || same.ProfileID != replaced.ProfileID || same.LayerRevision != replaced.LayerRevision || same.Generation != replaced.Generation || same.CommandUUID != "" {
				t.Fatalf("unchanged profile through another grant: %+v %v", same, err)
			}
			firstPresentation, err := service.Upload(agentCtx, session, other.String(), presentation, "first-presentation-key")
			if err != nil {
				t.Fatalf("first presentation: %v", err)
			}
			updatedPresentation := []byte(strings.Replace(string(presentation), "Presentation profile", "Updated presentation", 1))
			updated, err := service.Upload(agentCtx, session, other.String(), updatedPresentation, "replace-presentation-key")
			if err != nil || updated.ProfileID == firstPresentation.ProfileID || updated.DisplayName != "Updated presentation" {
				t.Fatalf("ordinary replacement without a pin: %+v %v", updated, err)
			}
		})
	}
}

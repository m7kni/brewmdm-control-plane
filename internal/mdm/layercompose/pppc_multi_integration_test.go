package layercompose

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/layerread"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiles"
)

func TestLayerPPPCOverlapWithholdsNewFileVaultUntilRetraction(t *testing.T) {
	t.Parallel()
	h, service, authoring, _, worker, enrolment, _, fileVault, owner := fileVaultLayerFixture(t)
	ctx := context.Background()
	raw := strings.NewReplacer("AddressBook", "SystemPolicyDownloadsFolder", ">Allow<", ">Deny<").Replace(string(q4Profile()))
	first, err := service.Upload(ctx, owner, enrolment.String(), []byte(raw), "downloads-first-import")
	if err != nil {
		t.Fatal(err)
	}
	replay, err := service.Upload(ctx, owner, enrolment.String(), []byte(raw), "downloads-first-import")
	if err != nil || replay.LayerAssignmentID != first.LayerAssignmentID || replay.LayerRevision != first.LayerRevision {
		t.Fatalf("same import did not replay the original claim: %v", err)
	}
	secondRaw := strings.NewReplacer(
		"com.example.layer-adapter", "com.example.second-adapter",
		"aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", "cccccccc-cccc-4ccc-8ccc-cccccccccccc",
		"bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb", "dddddddd-dddd-4ddd-8ddd-dddddddddddd",
	).Replace(raw)
	// Exercise a pre-existing overlap through the layer authoring entry point.
	// Raw upload admission must not change how the composer handles this pair.
	second, err := authoring.Create(ctx, owner, AssignmentInput{SelectorKind: "device", EnrolmentID: enrolment, DisplayName: "Second Downloads profile", ProfileRaw: []byte(secondRaw)}, "downloads-second-import")
	if err != nil || first.LayerAssignmentID == second.AssignmentID.String() {
		t.Fatalf("separate authoring did not create a distinct claim: %v", err)
	}
	if err := worker.Tick(ctx); err != nil {
		t.Fatal(err)
	}
	reader, err := layerread.NewService(h.ApplicationPool(), 32)
	if err != nil {
		t.Fatal(err)
	}
	view, err := reader.Configuration(ctx, owner, enrolment.String())
	if err != nil {
		t.Fatal(err)
	}
	if view.Evaluation == nil || view.Evaluation.Status != "conflict" || !view.Pending || view.AcceptedGeneration != 0 || len(view.Conflicts) != 1 {
		t.Fatal("expected a pending conflict without an accepted generation")
	}
	conflict := view.Conflicts[0]
	ids := map[string]int64{}
	for _, claimant := range conflict.Claimants {
		ids[claimant.AssignmentID] = claimant.Revision
	}
	if !strings.HasPrefix(conflict.Key, "pppc/SystemPolicyDownloadsFolder/") || len(conflict.Claimants) != 2 || ids[first.LayerAssignmentID] != first.LayerRevision || ids[second.AssignmentID.String()] != second.Revision {
		t.Fatal("expected the Downloads policy unit and both independent source revisions")
	}
	if len(view.Withheld) != 1 || view.Withheld[0].Key != "filevault" || view.Withheld[0].Kind != "grant" || view.Withheld[0].CandidateSource == nil || view.Withheld[0].CandidateSource.AssignmentID != fileVault.Assignment.LayerAssignmentID {
		t.Fatal("expected the new FileVault claim to be withheld")
	}
	var commands int
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_profile_command_ownership o JOIN mdm_profile_assignments p ON p.id=o.assignment_id WHERE p.enrolment_id=$1`, enrolment).Scan(&commands); err != nil || commands != 0 {
		t.Fatalf("conflict emitted profile commands: %d, %v", commands, err)
	}
	if _, err := service.Remove(ctx, owner, enrolment.String(), "com.example.second-adapter", "downloads-retract-second"); err != nil {
		t.Fatal(err)
	}
	if err := worker.Tick(ctx); err != nil {
		t.Fatal(err)
	}
	resolved, err := reader.Configuration(ctx, owner, enrolment.String())
	if err != nil {
		t.Fatal(err)
	}
	if resolved.Evaluation == nil || resolved.Evaluation.Status != "selected" || len(resolved.Conflicts) != 0 || len(resolved.Withheld) != 0 || resolved.AcceptedGeneration != 1 {
		t.Fatal("expected a selected generation with no conflict after retraction")
	}
	var queued bool
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT EXISTS(
SELECT 1 FROM mdm_profile_command_ownership o
JOIN mdm_profile_assignments p ON p.id=o.assignment_id
JOIN mdm_enrolment_queue q ON q.id=o.queue_id
JOIN mdm_commands c ON c.id=q.command_id
WHERE p.enrolment_id=$1 AND p.profile_identifier=$2 AND c.request_type='InstallProfile' AND q.state='queued')`, enrolment, fileVault.Assignment.ProfileIdentifier).Scan(&queued); err != nil || !queued {
		t.Fatalf("FileVault install not queued after conflict resolved: %v", err)
	}
}

func TestRawProfileUploadRefusesIdenticalDeviceClaim(t *testing.T) {
	t.Parallel()
	_, service, _, _, _, enrolment, _, _, owner := fileVaultLayerFixture(t)
	ctx := t.Context()
	raw := q4Profile()
	first, err := service.Upload(ctx, owner, enrolment.String(), raw, "duplicate-first-import")
	if err != nil {
		t.Fatal(err)
	}
	duplicate := secondPPPCProfile(string(raw), "AddressBook")
	if _, err := service.Upload(ctx, owner, enrolment.String(), duplicate, "duplicate-second-import"); !errors.Is(err, profiles.ErrConflict) || !strings.Contains(err.Error(), "identical device profile claim") {
		t.Fatalf("identical device profile claim was not refused with its reason: %v", err)
	}
	deliveries, err := service.ListForEnrolment(ctx, owner, enrolment.String())
	if err != nil {
		t.Fatal(err)
	}
	var originals int
	for _, delivery := range deliveries {
		if delivery.Source != "raw_upload" {
			continue
		}
		if delivery.LayerAssignmentID != first.LayerAssignmentID || delivery.LayerRevision != first.LayerRevision {
			t.Fatalf("refused upload changed the listed claims: %+v", delivery)
		}
		originals++
	}
	if originals != 1 {
		t.Fatalf("listed original raw claims = %d, want 1", originals)
	}
}

func TestRawProfileUploadReadbackReportsWithheldRevision(t *testing.T) {
	t.Parallel()
	_, service, authoring, _, worker, enrolment, _, _, owner := fileVaultLayerFixture(t)
	ctx := t.Context()
	raw := string(q4Profile())
	first, err := service.Upload(ctx, owner, enrolment.String(), []byte(raw), "readback-first-import")
	if err != nil {
		t.Fatal(err)
	}
	duplicate, err := authoring.Create(ctx, owner, AssignmentInput{SelectorKind: "device", EnrolmentID: enrolment, DisplayName: "Duplicate Contacts profile", ProfileRaw: secondPPPCProfile(raw, "AddressBook")}, "readback-second-import")
	if err != nil {
		t.Fatal(err)
	}
	if err := worker.Tick(ctx); err != nil {
		t.Fatal(err)
	}
	// A new, unrelated grant has not been evaluated merely because this device
	// already has a recorded conflict. Its exact revision must be evaluated.
	third := strings.NewReplacer("AddressBook", "SystemPolicyAllFiles", "layer-adapter", "new-grant",
		"aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee",
		"bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb", "ffffffff-ffff-4fff-8fff-ffffffffffff").Replace(raw)
	grant, err := service.Upload(ctx, owner, enrolment.String(), []byte(third), "readback-third-import")
	if err != nil || grant.State != "evaluation_pending" || grant.CommandUUID != "" {
		t.Fatalf("want a receipt for evaluation, not device delivery: %+v, %v", grant, err)
	}
	read := func(want string) profiles.Delivery {
		t.Helper()
		deliveries, err := service.ListForEnrolment(ctx, owner, enrolment.String())
		if err != nil {
			t.Fatal(err)
		}
		for _, delivery := range deliveries {
			if delivery.LayerAssignmentID == grant.LayerAssignmentID && delivery.LayerRevision == grant.LayerRevision {
				if delivery.State != want || delivery.CommandUUID != "" {
					t.Fatalf("readback of uploaded revision = %q, want %q without a command", delivery.State, want)
				}
				return delivery
			}
		}
		t.Fatal("upload receipt does not match a listed revision")
		return profiles.Delivery{}
	}
	read("evaluation_pending")
	if err := worker.Tick(ctx); err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(read("evaluation_withheld"))
	if err != nil {
		t.Fatal(err)
	}
	var outcome struct {
		LayerConflict struct {
			Key       string `json:"key"`
			Claimants []struct {
				AssignmentID string `json:"assignmentId"`
				Revision     int64  `json:"revision"`
			} `json:"claimants"`
		} `json:"layerConflict"`
	}
	if err := json.Unmarshal(body, &outcome); err != nil {
		t.Fatal(err)
	}
	claimants := map[string]int64{}
	for _, source := range outcome.LayerConflict.Claimants {
		claimants[source.AssignmentID] = source.Revision
	}
	if !strings.HasPrefix(outcome.LayerConflict.Key, "pppc/AddressBook/") || len(outcome.LayerConflict.Claimants) != 2 || claimants[first.LayerAssignmentID] != first.LayerRevision || claimants[duplicate.AssignmentID.String()] != duplicate.Revision {
		t.Fatal("readback did not name the blocking Contacts setting and both claimants")
	}
	if _, err := service.Remove(ctx, owner, enrolment.String(), "com.example.second-adapter", "readback-retract-duplicate"); err != nil {
		t.Fatal(err)
	}
	if err := worker.Tick(ctx); err != nil {
		t.Fatal(err)
	}
	read("evaluation_selected")
}

func secondPPPCProfile(raw, service string) []byte {
	return []byte(strings.NewReplacer(
		"com.example.layer-adapter", "com.example.second-adapter",
		"aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", "cccccccc-cccc-4ccc-8ccc-cccccccccccc",
		"bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb", "dddddddd-dddd-4ddd-8ddd-dddddddddddd",
		"AddressBook", service,
	).Replace(raw))
}

func TestLayerPPPCMultipleSourcesOneUnitAndContentUUIDChangesOnRetraction(t *testing.T) {
	t.Parallel()
	h := layerHarness(t)
	ctx := context.Background()
	e := layerEnrolment(t, h)
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES($1,8191)`, e); err != nil {
		t.Fatal(err)
	}
	v, err := profiles.NewValidator(1 << 20)
	if err != nil {
		t.Fatal(err)
	}
	session := layerSession(t, h, "admin")
	a := NewAuthoring(h.ApplicationPool(), v, nil)
	if _, err := a.Create(ctx, session, AssignmentInput{SelectorKind: "device", EnrolmentID: e, DisplayName: "contacts", ProfileRaw: q4Profile()}, "pppc-contacts-key"); err != nil {
		t.Fatal(err)
	}
	second := string(q4Profile())
	second = strings.ReplaceAll(second, "com.example.layer-adapter", "com.example.second-adapter")
	second = strings.ReplaceAll(second, "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", "cccccccc-cccc-4ccc-8ccc-cccccccccccc")
	second = strings.ReplaceAll(second, "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb", "dddddddd-dddd-4ddd-8ddd-dddddddddddd")
	second = strings.ReplaceAll(second, "AddressBook", "Calendar")
	if _, err := v.ValidateForLayer([]byte(second)); err != nil {
		t.Fatalf("fixture: %v", err)
	}
	created, err := a.Create(ctx, session, AssignmentInput{SelectorKind: "device", EnrolmentID: e, DisplayName: "calendar", ProfileRaw: []byte(second)}, "pppc-calendar-key")
	if err != nil {
		t.Fatal(err)
	}
	delivery := profiles.NewPostgresStore(h.ApplicationPool(), audit.NewPostgresAppender())
	worker := NewWorker(h.ApplicationPool(), delivery, nil)
	if err := worker.Expand(ctx); err != nil {
		t.Fatal(err)
	}
	if err := worker.EvaluateEnrolment(ctx, e); err != nil {
		t.Fatal(err)
	}
	var original string
	var units, contributors int
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT profile.profile_uuid::text,(SELECT count(*) FROM mdm_layer_units WHERE enrolment_id=$1),(SELECT count(*) FROM mdm_layer_generation_entries WHERE enrolment_id=$1 AND generation=1 AND compile_unit='pppc') FROM mdm_layer_units unit JOIN mdm_profiles profile ON profile.id=unit.profile_id WHERE unit.enrolment_id=$1`, e).Scan(&original, &units, &contributors); err != nil {
		t.Fatal(err)
	}
	if units != 1 || contributors != 2 {
		t.Fatalf("PPPC sources split: units=%d entries=%d", units, contributors)
	}
	if _, err := a.Revise(ctx, session, created.AssignmentID, RevisionInput{State: "retracted"}, "pppc-calendar-retract"); err != nil {
		t.Fatal(err)
	}
	if err := worker.Expand(ctx); err != nil {
		t.Fatal(err)
	}
	if err := worker.EvaluateEnrolment(ctx, e); err != nil {
		t.Fatal(err)
	}
	var updated string
	var generation int64
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT profile.profile_uuid::text,assignment.generation FROM mdm_layer_units unit JOIN mdm_profiles profile ON profile.id=unit.profile_id JOIN mdm_profile_assignments assignment ON assignment.id=unit.profile_assignment_id WHERE unit.enrolment_id=$1`, e).Scan(&updated, &generation); err != nil {
		t.Fatal(err)
	}
	if updated == original || generation != 2 {
		t.Fatalf("stale ProfileList UUID reused on source withdrawal: %s -> %s generation=%d", original, updated, generation)
	}
}

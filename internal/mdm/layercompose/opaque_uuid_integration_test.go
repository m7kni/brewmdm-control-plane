package layercompose

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/groups"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiles"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func TestLayerOpaqueChangedBytesWithSamePayloadUUIDWithholdsWholeGeneration(t *testing.T) {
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
	original := layerOpaqueProfile(t)
	created, err := a.Create(ctx, session, AssignmentInput{SelectorKind: "device", EnrolmentID: e, DisplayName: "opaque", ProfileRaw: original}, "opaque-uuid-initial-key")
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
	changed := bytes.Replace(original, []byte("Managed endpoint"), []byte("Altered endpoint"), 1)
	if bytes.Equal(changed, original) {
		t.Fatal("fixture did not change bytes")
	}
	seedPreviouslyAdmittedUUIDReuse(t, h, a, session, created.AssignmentID, changed, "opaque-uuid-changed-key")
	if err := worker.Expand(ctx); err != nil {
		t.Fatal(err)
	}
	if err := worker.EvaluateEnrolment(ctx, e); err != nil {
		t.Fatal(err)
	}
	var status string
	var accepted, profileGeneration, commands int
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT head.status,head.accepted_generation,assignment.generation,(SELECT count(*) FROM mdm_profile_command_ownership WHERE assignment_id=assignment.id) FROM mdm_layer_device_state head JOIN mdm_profile_assignments assignment ON assignment.enrolment_id=head.enrolment_id WHERE head.enrolment_id=$1`, e).Scan(&status, &accepted, &profileGeneration, &commands); err != nil {
		t.Fatal(err)
	}
	if status != "rejected-compile-invalid" || accepted != 1 || profileGeneration != 1 || commands != 1 {
		t.Fatalf("stale UUID revision published: status=%s accepted=%d profile=%d commands=%d", status, accepted, profileGeneration, commands)
	}
}

func TestLayerOpaqueHistoricalUUIDCannotBeReusedForDifferentBytes(t *testing.T) {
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
	s := layerSession(t, h, "admin")
	a := NewAuthoring(h.ApplicationPool(), v, nil)
	first := layerOpaqueProfile(t)
	created, err := a.Create(ctx, s, AssignmentInput{SelectorKind: "device", EnrolmentID: e, DisplayName: "A", ProfileRaw: first}, "opaque-historical-a-create")
	if err != nil {
		t.Fatal(err)
	}
	worker := NewWorker(h.ApplicationPool(), profiles.NewPostgresStore(h.ApplicationPool(), audit.NewPostgresAppender()), nil)
	if err := worker.Tick(ctx); err != nil {
		t.Fatal(err)
	}
	var uuidA string
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT profile_uuid::text FROM mdm_profiles WHERE id=(SELECT profile_id FROM mdm_layer_units WHERE enrolment_id=$1)`, e).Scan(&uuidA); err != nil {
		t.Fatal(err)
	}
	// B changes both bytes and top-level UUID. C reuses A's UUID but not A's bytes.
	uuidB := "c9b8a7d6-e5f4-4321-8abc-123456789abc"
	second := bytes.ReplaceAll(first, []byte(uuidA), []byte(uuidB))
	if bytes.Equal(first, second) {
		t.Fatalf("fixture A UUID %q not found", uuidA)
	}
	if _, err := a.Revise(ctx, s, created.AssignmentID, RevisionInput{State: "claim", ProfileRaw: second}, "opaque-historical-b-revise"); err != nil {
		t.Fatal(err)
	}
	if err := worker.Tick(ctx); err != nil {
		t.Fatal(err)
	}
	var accepted int64
	var status string
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT accepted_generation,status FROM mdm_layer_device_state WHERE enrolment_id=$1`, e).Scan(&accepted, &status); err != nil || accepted != 2 || status != "selected" {
		t.Fatalf("B not selected: generation=%d status=%s err=%v", accepted, status, err)
	}
	third := bytes.Replace(first, []byte("Managed endpoint"), []byte("Reused UUID endpoint"), 1)
	if bytes.Equal(first, third) {
		t.Fatal("fixture C bytes unchanged")
	}
	seedPreviouslyAdmittedUUIDReuse(t, h, a, s, created.AssignmentID, third, "opaque-historical-c-revise")
	if err := worker.Tick(ctx); err != nil {
		t.Fatal(err)
	}
	var generation int64
	var commands int
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT head.status,head.accepted_generation,assignment.generation,(SELECT count(*) FROM mdm_profile_command_ownership WHERE assignment_id=assignment.id) FROM mdm_layer_device_state head JOIN mdm_profile_assignments assignment ON assignment.enrolment_id=head.enrolment_id WHERE head.enrolment_id=$1`, e).Scan(&status, &accepted, &generation, &commands); err != nil {
		t.Fatal(err)
	}
	if status != "rejected-compile-invalid" || accepted != 2 || generation != 2 || commands != 2 {
		t.Fatalf("historical A UUID reused with C bytes: status=%s accepted=%d generation=%d commands=%d", status, accepted, generation, commands)
	}
	rows, err := a.ListProfiles(ctx, s, e.String())
	if err != nil || len(rows) != 1 || rows[0].LayerAssignmentID != created.AssignmentID.String() || rows[0].LayerRevision != 3 {
		t.Fatalf("current enrolment delivery: %+v: %v", rows, err)
	}
	assertUUIDRejection(t, rows[0])
}

func TestGroupMemberReportsUUIDRejectionOfCurrentRevision(t *testing.T) {
	t.Parallel()
	h := layerHarness(t)
	ctx, pool := t.Context(), h.ApplicationPool()
	e := layerEnrolment(t, h)
	if _, err := pool.Exec(ctx, `INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES($1,8191)`, e); err != nil {
		t.Fatal(err)
	}
	admin, writer := layerSession(t, h, "admin"), layerSession(t, h, "admin")
	group := layerGroup(t, h, admin)
	groupService := groups.NewService(pool, groups.Limits{PageItems: 10, CursorUTF8Bytes: 1024, ResponseBytes: 65536, NameUTF8Bytes: 128, DescriptionUTF8Bytes: 512, MaximumTargets: 10})
	digest := sha256.Sum256([]byte("opaque UUID group membership"))
	if _, err := groupService.ReviseAt(ctx, groups.ReviseInput{UserID: admin.UserID, SessionID: admin.ID, GroupID: group.String(), Name: "Layer group", EnrolmentIDs: []string{e.String()}, IdempotencyDigest: digest[:], RequestFingerprint: digest[:]}, 1); err != nil {
		t.Fatal(err)
	}
	v, err := profiles.NewValidator(1 << 20)
	if err != nil {
		t.Fatal(err)
	}
	a := NewAuthoring(pool, v, nil)
	original := layerOpaqueProfile(t)
	input := AssignmentInput{SelectorKind: "group", GroupID: group, DisplayName: "Opaque", ProfileRaw: original}
	if _, err := a.SetGroupPriority(ctx, writer, group, 20, "group-opaque-uuid-priority"); err != nil {
		t.Fatal(err)
	}
	created, err := a.Create(ctx, writer, input, "group-opaque-uuid-initial")
	if err != nil {
		t.Fatal(err)
	}
	worker := NewWorker(pool, profiles.NewPostgresStore(pool, audit.NewPostgresAppender()), nil)
	t.Cleanup(func() { _ = worker.Close() })
	tick := func() {
		t.Helper()
		if err := worker.Tick(ctx); err != nil {
			t.Fatal(err)
		}
	}
	read := func() MemberDelivery {
		t.Helper()
		page, err := a.ListMembers(ctx, writer, created.AssignmentID, "", 10)
		if err != nil || len(page.Items) != 1 || page.Items[0].EnrolmentID != e {
			t.Fatalf("group delivery: %+v: %v", page, err)
		}
		return page.Items[0]
	}
	tick()
	if member := read(); member.State != "imperative_install_pending" {
		t.Fatalf("original group delivery: %+v", member)
	}
	changed := bytes.Replace(original, []byte("Managed endpoint"), []byte("Altered endpoint"), 1)
	if bytes.Equal(changed, original) {
		t.Fatal("fixture did not change bytes")
	}
	seedPreviouslyAdmittedUUIDReuse(t, h, a, writer, created.AssignmentID, changed, "group-opaque-uuid-changed")
	tick()
	member := read()
	assertUUIDRejection(t, member)
	if member.SelectedRoute != nil || member.Issue != nil {
		t.Fatalf("rejected revision borrowed the retained delivery: %+v", member)
	}
	rows, err := a.ListProfiles(ctx, writer, e.String())
	if err != nil || len(rows) != 1 || rows[0].LayerAssignmentID != created.AssignmentID.String() || rows[0].LayerRevision != 2 {
		t.Fatalf("rejected group revision missing from enrolment deliveries: %+v: %v", rows, err)
	}
	assertUUIDRejection(t, rows[0])
	if _, err := a.Revise(ctx, writer, created.AssignmentID, RevisionInput{State: "claim", ProfileRaw: original}, "group-opaque-uuid-restored"); err != nil {
		t.Fatal(err)
	}
	if member := read(); member.State == "rejected" {
		t.Fatalf("later revision inherited old rejection: %+v", member)
	}
	if rows, err := a.ListProfiles(ctx, writer, e.String()); err != nil || len(rows) != 0 {
		t.Fatalf("superseded rejection remained in enrolment deliveries: %+v: %v", rows, err)
	}
}

func TestLayerCreateReportsUnsetGroupPriority(t *testing.T) {
	t.Parallel()
	h := layerHarness(t)
	ctx, pool := t.Context(), h.ApplicationPool()
	writer := layerSession(t, h, "admin")
	group := layerGroup(t, h, writer)
	v, err := profiles.NewValidator(1 << 20)
	if err != nil {
		t.Fatal(err)
	}
	a := NewAuthoring(pool, v, nil)
	input := AssignmentInput{SelectorKind: "group", GroupID: group, DisplayName: "Opaque", ProfileRaw: layerOpaqueProfile(t)}
	const key = "group-unset-priority-create"
	if _, err := a.Create(ctx, writer, input, key); !errors.Is(err, ErrConflict) || err.Error() != "group-priority-unset" {
		t.Fatalf("group without priority = %v, want group-priority-unset conflict", err)
	}
	if _, err := a.SetGroupPriority(ctx, writer, group, 20, "group-unset-priority-set"); err != nil {
		t.Fatal(err)
	}
	if created, err := a.Create(ctx, writer, input, key); err != nil || created.Revision != 1 {
		t.Fatalf("assignment after explicit priority: %+v: %v", created, err)
	}
}

// Model a pending revision from before preflight. Use normal authoring to create
// the revision and trigger, then alter only the unmaterialised fixture profile.
// The tests must still exercise the worker's independent safety check.
func seedPreviouslyAdmittedUUIDReuse(t *testing.T, h *testdb.Harness, a *Authoring, actor auth.Session, assignment uuid.UUID, raw []byte, key string) {
	t.Helper()
	ctx := t.Context()
	profile, err := a.validator.ValidateForLayer(raw)
	if err != nil {
		t.Fatal(err)
	}
	safe := bytes.Replace(raw, []byte(profile.ProfileUUID), []byte(uuid.NewString()), 1)
	if bytes.Equal(safe, raw) {
		t.Fatal("fixture UUID did not change")
	}
	revision, err := a.Revise(ctx, actor, assignment, RevisionInput{State: "claim", ProfileRaw: safe}, key)
	if err != nil {
		t.Fatal(err)
	}
	tag, err := h.AdminPool().Exec(ctx, `UPDATE mdm_profiles SET profile_uuid=$3,raw_profile=$4,raw_sha256=$5
WHERE id=(SELECT profile_id FROM mdm_layer_assignment_revisions WHERE assignment_id=$1 AND revision=$2)`, assignment, revision.Revision, profile.ProfileUUID, raw, profile.RawSHA256[:])
	if err != nil || tag.RowsAffected() != 1 {
		t.Fatalf("seed previously admitted profile: %s: %v", tag, err)
	}
}

// Inspect the wire fields without requiring the new response type on the base.
func assertUUIDRejection(t *testing.T, delivery any) {
	t.Helper()
	raw, err := json.Marshal(delivery)
	if err != nil {
		t.Fatal(err)
	}
	var outcome struct {
		State  string `json:"state"`
		Reason string `json:"rejectionReason"`
	}
	if err := json.Unmarshal(raw, &outcome); err != nil {
		t.Fatal(err)
	}
	if outcome.State != "rejected" || outcome.Reason != "profile-uuid-reused" {
		t.Fatalf("delivery outcome = %+v, want rejected with profile-uuid-reused", outcome)
	}
}

package layercompose

import (
	"bytes"
	"crypto/sha256"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/groups"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiles"
)

func TestProfileUUIDReuseRefusedBeforeEvaluation(t *testing.T) {
	t.Parallel()
	for _, surface := range []string{"upload", "device-revision", "group-revision"} {
		t.Run(surface, func(t *testing.T) {
			h := layerHarness(t)
			ctx, pool := t.Context(), h.ApplicationPool()
			e := layerEnrolment(t, h)
			if _, err := pool.Exec(ctx, `INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES($1,8191)`, e); err != nil {
				t.Fatal(err)
			}
			writer := layerSession(t, h, "admin")
			v, err := profiles.NewValidator(1 << 20)
			if err != nil {
				t.Fatal(err)
			}
			delivery := profiles.NewPostgresStore(pool, audit.NewPostgresAppender())
			a := NewAuthoring(pool, v, nil)
			service, err := profiles.NewService(delivery, v)
			if err != nil {
				t.Fatal(err)
			}
			service.SetLayerAdapter(a)
			original := layerOpaqueProfile(t)
			input := AssignmentInput{SelectorKind: "device", EnrolmentID: e, DisplayName: "Opaque", ProfileRaw: original}
			if surface == "group-revision" {
				admin := layerSession(t, h, "admin")
				group := layerGroup(t, h, admin)
				groupService := groups.NewService(pool, groups.Limits{PageItems: 10, CursorUTF8Bytes: 1024, ResponseBytes: 65536, NameUTF8Bytes: 128, DescriptionUTF8Bytes: 512, MaximumTargets: 10})
				digest := sha256.Sum256([]byte("preflight group membership"))
				if _, err := groupService.ReviseAt(ctx, groups.ReviseInput{UserID: admin.UserID, SessionID: admin.ID, GroupID: group.String(), Name: "Layer group", EnrolmentIDs: []string{e.String()}, IdempotencyDigest: digest[:], RequestFingerprint: digest[:]}, 1); err != nil {
					t.Fatal(err)
				}
				if _, err := a.SetGroupPriority(ctx, writer, group, 20, "preflight-group-priority"); err != nil {
					t.Fatal(err)
				}
				input = AssignmentInput{SelectorKind: "group", GroupID: group, DisplayName: "Opaque", ProfileRaw: original}
			}
			var mutate func([]byte, string) (int64, error)
			if surface == "upload" {
				mutate = func(raw []byte, key string) (int64, error) {
					result, err := service.Upload(ctx, writer, e.String(), raw, key)
					return result.LayerRevision, err
				}
				if rev, err := mutate(original, "preflight-profile-original"); err != nil || rev != 1 {
					t.Fatalf("original upload revision=%d: %v", rev, err)
				}
			} else {
				created, err := a.Create(ctx, writer, input, "preflight-profile-original")
				if err != nil {
					t.Fatal(err)
				}
				mutate = func(raw []byte, key string) (int64, error) {
					result, err := a.Revise(ctx, writer, created.AssignmentID, RevisionInput{State: "claim", ProfileRaw: raw}, key)
					return result.Revision, err
				}
			}
			worker := NewWorker(pool, delivery, nil)
			t.Cleanup(func() { _ = worker.Close() })
			if err := worker.Tick(ctx); err != nil {
				t.Fatal(err)
			}
			var selectedUUID string
			if err := pool.QueryRow(ctx, `SELECT p.profile_uuid::text FROM mdm_layer_units u JOIN mdm_profiles p ON p.id=u.profile_id
WHERE u.enrolment_id=$1 AND EXISTS (SELECT 1 FROM mdm_profile_route_actions a WHERE a.assignment_id=u.profile_assignment_id AND a.profile_id=p.id)`, e).Scan(&selectedUUID); err != nil {
				t.Fatalf("original profile has no selected unit with a retained delivery action: %v", err)
			}
			changed := bytes.Replace(original, []byte("Managed endpoint"), []byte("Changed endpoint"), 1)
			if bytes.Equal(original, changed) {
				t.Fatal("fixture bytes did not change")
			}
			const key = "preflight-profile-replacement"
			if revision, err := mutate(changed, key); err == nil || err.Error() != "profile-uuid-reused" {
				t.Fatalf("changed bytes got revision %d and error %v, want profile-uuid-reused before evaluation", revision, err)
			}
			fresh := bytes.Replace(changed, []byte(selectedUUID), []byte("c9b8a7d6-e5f4-4321-8abc-123456789abc"), 1)
			if bytes.Equal(fresh, changed) {
				t.Fatal("fixture UUID did not change")
			}
			if rev, err := mutate(fresh, key); err != nil || rev != 2 {
				t.Fatalf("corrected bytes should take revision 2 with the same request key, got revision %d: %v", rev, err)
			}
		})
	}
}

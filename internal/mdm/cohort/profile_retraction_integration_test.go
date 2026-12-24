package cohort

import (
	"crypto/sha256"
	"errors"
	"slices"
	"testing"

	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/groups"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/layercompose"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiles"
	protocolruntime "github.com/m7kni/brewmdm-protocol/go/protocol"
)

func TestProfileRetractionAdapterResultShapes(t *testing.T) {
	t.Parallel()
	s, h, owner, _, enrolment := publicationFixture(t)
	ctx := t.Context()
	pool := h.ApplicationPool()
	adapter := layercompose.NewAuthoring(pool, s.profileValidator, nil)
	s.WithMaterializer(Materializer{Profiles: adapter})
	published := regressionPPPC(t, s, "Allow")
	publication, item := acceptRegression(t, s, owner, Request{Workloads: []Proposal{published}}, "")
	if err := s.MaterialiseOne(ctx, item); err != nil {
		t.Fatal(err)
	}
	var publishedIdentifier string
	if err := pool.QueryRow(ctx, `SELECT profile_identifier FROM mdm_profiles WHERE id=$1`, published.SourceID).Scan(&publishedIdentifier); err != nil {
		t.Fatal(err)
	}

	// RetractProfile returns a removal receipt, not the selected claim's payload.
	removed, found, err := adapter.RetractProfile(ctx, owner, enrolment.String(), publishedIdentifier, "adapter-result-published")
	var conflict *profiles.PublishedClaimConflict
	if found || removed != (profiles.Removal{}) || !errors.As(err, &conflict) || conflict.PublicationID.String() != publication.ID {
		t.Fatalf("published claim: result=%+v found=%t err=%v, want only a conflict naming %s", removed, found, err, publication.ID)
	}

	// Keep the published claim live and give the direct claim a distinct PPPC key.
	// A different profile identifier alone does not change the key.
	directSource := regressionPPPCForApp(t, s, "com.example.direct-app", "Allow")
	var raw []byte
	if err := pool.QueryRow(ctx, `SELECT raw_profile FROM mdm_profiles WHERE id=$1`, directSource.SourceID).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	direct, err := adapter.UpsertProfile(ctx, owner, enrolment.String(), raw, "raw_upload", "adapter-result-direct-upload", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	var payloadTypes, absentKeys []string
	if err := pool.QueryRow(ctx, `SELECT profile.payload_types, revision.absent_keys
FROM mdm_layer_assignment_revisions revision JOIN mdm_profiles profile ON profile.id=revision.profile_id
WHERE revision.assignment_id=$1 AND revision.revision=$2 AND revision.state='claim'`, direct.LayerAssignmentID, direct.LayerRevision).Scan(&payloadTypes, &absentKeys); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(payloadTypes, []string{"com.apple.TCC.configuration-profile-policy"}) || len(absentKeys) != 0 {
		t.Fatalf("direct claim: payload types=%v absent keys=%v, want only PPPC and no absent keys", payloadTypes, absentKeys)
	}

	removed, found, err = adapter.RetractProfile(ctx, owner, enrolment.String(), "com.example.no-matching-profile", "adapter-result-no-match")
	if err != nil || found || removed != (profiles.Removal{}) {
		t.Fatalf("missing match on existing enrolment: result=%+v found=%t err=%v, want no result and no error", removed, found, err)
	}

	removed, found, err = adapter.RetractProfile(ctx, owner, enrolment.String(), direct.ProfileIdentifier, "adapter-result-direct")
	if err != nil || !found || removed.EnrolmentID != enrolment.String() || removed.PayloadIdentifier != direct.ProfileIdentifier ||
		removed.LayerAssignmentID != direct.LayerAssignmentID || removed.LayerRevision != direct.LayerRevision+1 ||
		removed.State != "evaluation_pending" || removed.CommandUUID != "" || removed.RequestedAt.IsZero() {
		t.Fatalf("direct claim: result=%+v found=%t err=%v, want receipt for retraction of %s revision %d", removed, found, err, direct.LayerAssignmentID, direct.LayerRevision)
	}
}

func TestDirectRetractionLeavesGroupPublishedProfileActive(t *testing.T) {
	t.Parallel()
	s, h, owner, _, enrolment := publicationFixture(t)
	ctx := t.Context()
	pool := h.ApplicationPool()
	var endpoint string
	if err := pool.QueryRow(ctx, `SELECT c.agent_device_id::text FROM mdm_agent_device_correlations c JOIN mdm_enrolments e USING (device_channel_id) WHERE e.id=$1`, enrolment).Scan(&endpoint); err != nil {
		t.Fatal(err)
	}
	limits, err := adminapi.LimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	manager := groups.NewService(pool, groups.Limits{PageItems: limits.PageItems, CursorUTF8Bytes: limits.CursorUTF8Bytes, ResponseBytes: limits.ResponseBytes, NameUTF8Bytes: limits.DeviceGroupNameUTF8Bytes, DescriptionUTF8Bytes: limits.DeviceGroupDescriptionUTF8Bytes, MaximumTargets: protocolruntime.OperationCommandOperationTargets})
	createGroup := func(name string) string {
		t.Helper()
		digest := sha256.Sum256([]byte(name))
		group, err := manager.Create(ctx, groups.CreateInput{UserID: owner.UserID, SessionID: owner.ID, Name: name, EndpointIDs: []string{endpoint}, IdempotencyDigest: digest[:], RequestFingerprint: digest[:]})
		if err != nil {
			t.Fatal(err)
		}
		return group.Group.ID
	}
	firstGroup, secondGroup := createGroup("First profile group"), createGroup("Second profile group")

	adapter := layercompose.NewAuthoring(pool, s.profileValidator, nil)
	s.WithMaterializer(Materializer{Profiles: adapter})
	service, err := profiles.NewService(profiles.NewPostgresStore(pool, audit.NewPostgresAppender()), s.profileValidator)
	if err != nil {
		t.Fatal(err)
	}
	service.SetLayerAdapter(adapter)
	proposal := regressionPPPC(t, s, "Allow")
	var identifier string
	var raw []byte
	if err := pool.QueryRow(ctx, `SELECT profile_identifier, raw_profile FROM mdm_profiles WHERE id=$1`, proposal.SourceID).Scan(&identifier, &raw); err != nil {
		t.Fatal(err)
	}
	publish := func(p Proposal) (Publication, string) {
		t.Helper()
		publication, item := acceptRegression(t, s, owner, Request{Workloads: []Proposal{p}}, "")
		if err := s.MaterialiseOne(ctx, item); err != nil {
			t.Fatal(err)
		}
		state, err := s.Publication(ctx, owner, publication.ID)
		if err != nil || state.Materialised != 1 || state.Blocked != 0 {
			t.Fatalf("target did not materialise: %+v, err=%v", state, err)
		}
		return publication, item
	}
	currentClaim := func() profiles.Delivery {
		t.Helper()
		listed, err := service.ListForEnrolment(ctx, owner, enrolment.String())
		if err != nil || len(listed) != 1 || listed[0].ProfileIdentifier != identifier || listed[0].LayerAssignmentID == "" {
			t.Fatalf("expected one live layer claim for %q, got %+v, err=%v", identifier, listed, err)
		}
		return listed[0]
	}
	refuseDirectRemoval := func(publication Publication, key string) {
		t.Helper()
		removed, err := service.Remove(ctx, owner, enrolment.String(), identifier, key)
		var conflict *profiles.PublishedClaimConflict
		if !errors.As(err, &conflict) || conflict.PublicationID.String() != publication.ID {
			t.Fatalf("direct removal of group claim: result=%+v, err=%v, want conflict naming current publication %s", removed, err, publication.ID)
		}
	}

	proposal.IncludeGroups = []string{firstGroup, secondGroup}
	first, firstItem := publish(proposal)
	original := currentClaim()
	refuseDirectRemoval(first, "refuse-first-group-removal")
	if got := currentClaim(); got.LayerAssignmentID != original.LayerAssignmentID || got.LayerRevision != original.LayerRevision || got.ProfileID != original.ProfileID {
		t.Fatalf("refused removal changed the live claim: before=%+v after=%+v", original, got)
	}

	// Dropping one group must not withdraw the Mac that still matches the other.
	proposal.IncludeGroups = []string{secondGroup}
	second, _ := publish(proposal)
	if err := s.MaterialiseOne(ctx, firstItem); err != nil {
		t.Fatal(err)
	}
	refuseDirectRemoval(second, "refuse-retained-group-removal")
	if got := currentClaim(); got.LayerAssignmentID != original.LayerAssignmentID || got.LayerRevision != original.LayerRevision+1 {
		t.Fatalf("expected the newer claim on the retained target, before=%+v after=%+v", original, got)
	}
	var removes int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM mdm_commands WHERE request_type='RemoveProfile'`).Scan(&removes); err != nil || removes != 0 {
		t.Fatalf("refused removals queued %d commands, err=%v", removes, err)
	}

	// The publisher can exclude the target. Only then can a new direct claim
	// for the same profile be created and withdrawn by the device profile API.
	proposal.Exceptions = map[string]bool{enrolment.String(): false}
	publish(proposal)
	if listed, err := service.ListForEnrolment(ctx, owner, enrolment.String()); err != nil || len(listed) != 0 {
		t.Fatalf("withdrawn group revision still listed: %+v, err=%v", listed, err)
	}
	direct, err := service.Upload(ctx, owner, enrolment.String(), raw, "upload-direct-profile-after-withdrawal")
	if err != nil || direct.LayerAssignmentID == "" || direct.LayerAssignmentID == original.LayerAssignmentID {
		t.Fatalf("expected a separate direct claim, got %+v, err=%v", direct, err)
	}
	removed, err := service.Remove(ctx, owner, enrolment.String(), identifier, "remove-direct-profile-after-withdrawal")
	if err != nil || removed.LayerAssignmentID != direct.LayerAssignmentID || removed.LayerRevision != direct.LayerRevision+1 {
		t.Fatalf("direct claim was not retracted: %+v, err=%v", removed, err)
	}
	if listed, err := service.ListForEnrolment(ctx, owner, enrolment.String()); err != nil || len(listed) != 0 {
		t.Fatalf("withdrawn direct revision still listed: %+v, err=%v", listed, err)
	}
}

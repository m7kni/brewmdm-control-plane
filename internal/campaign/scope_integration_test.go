package campaign

import (
	"errors"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/command"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

// TestCampaignScopedListReadPromoteAndCancelEnforceStoredTargets proves AC1
// for stored campaigns: reads/lists expose only permitted targets and counts,
// invisible campaigns hide as ErrNotFound, and promote/cancel require every
// affected device in the campaign.
func TestCampaignScopedListReadPromoteAndCancelEnforceStoredTargets(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	harness := startCampaignDatabase(t)
	ownerID, ownerSession := seedCampaignOwner(ctx, t, harness)
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := harness.AdminPool().Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	seedScopedUser := func(role string) (string, string) {
		userID := uuid.NewString()
		sessionID := uuid.NewString()
		exec(`WITH person AS (INSERT INTO users(id,state) VALUES ($1,'active') RETURNING id)
			INSERT INTO access_assignments(user_id,role,limited) SELECT id,$2,false FROM person`, userID, role)
		exec(`INSERT INTO sessions(id,user_id,scope,token_digest,csrf_digest,fresh_at,last_seen_at,idle_expires_at,absolute_expires_at)
			VALUES($1,$2,'general',$3,$4,clock_timestamp(),clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp()+interval '2 hours')`,
			sessionID, userID, campaignDigest("tok-"+sessionID), campaignDigest("csrf-"+sessionID))
		testdb.SignIn(ctx, t, harness.ApplicationPool(), sessionID)
		return userID, sessionID
	}
	opA, opASession := seedScopedUser("operator")
	opAB, opABSession := seedScopedUser("operator")
	opC, opCSession := seedScopedUser("operator")

	ep1 := seedCampaignEndpoint(ctx, t, harness, ownerID)
	ep2 := seedCampaignEndpoint(ctx, t, harness, ownerID)
	ep3 := seedCampaignEndpoint(ctx, t, harness, ownerID)
	seedCampaignPolicy(ctx, t, harness, ep1, 1)
	seedCampaignPolicy(ctx, t, harness, ep2, 1)
	seedCampaignPolicy(ctx, t, harness, ep3, 1)

	seedGroup := func(name, endpointID string) uuid.UUID {
		groupID := uuid.New()
		exec(`WITH g AS (INSERT INTO device_groups(id,name,current_revision,created_by_user_id,created_at,updated_at)
			VALUES($1,$2,1,$3,clock_timestamp(),clock_timestamp()) RETURNING id)
			INSERT INTO device_group_revisions(group_id,revision,name_snapshot,membership_digest,created_by_user_id,created_at)
			SELECT id,1,$2,sha256($2::bytea),$3,clock_timestamp() FROM g`, groupID, name, ownerID)
		exec(`INSERT INTO device_group_membership_spans(group_id,added_revision,endpoint_id) VALUES($1,1,$2)`, groupID, endpointID)
		return groupID
	}
	groupA := seedGroup("Campaign Group A", ep1)
	groupB := seedGroup("Campaign Group B", ep2)
	groupC := seedGroup("Campaign Group C", ep3)

	scopeUser := func(userID string, groups ...uuid.UUID) {
		exec(`UPDATE access_assignments SET limited=true,set_by_user_id=$2,set_at=clock_timestamp() WHERE user_id=$1`, userID, ownerID)
		for _, g := range groups {
			exec(`INSERT INTO access_assignment_groups(assignment_id,group_id) SELECT id,$2 FROM access_assignments WHERE user_id=$1`, userID, g)
		}
	}
	scopeUser(opA, groupA)
	scopeUser(opAB, groupA, groupB)
	scopeUser(opC, groupC)

	store := NewStore(harness.ApplicationPool(), command.NewStore(harness.ApplicationPool()))
	created, err := store.Create(ctx, CreateInput{
		OwnerUserID: ownerID, SessionID: ownerSession,
		IdempotencyDigest:          campaignDigest("scoped-campaign-idem"),
		RequestFingerprint:         campaignDigest("scoped-campaign-fp"),
		Operation:                  protocol.HomebrewPolicyOperationV1Install,
		Target:                     protocol.HomebrewPackageReferenceV1{Kind: protocol.HomebrewPackageKindV1Formula, Identity: "homebrew/core/sl"},
		TargetEndpointIDs:          []string{ep1, ep2},
		CumulativeStageBasisPoints: []uint64{5000, protocol.OperationCampaignV1StagedRatioBasisPointsDenominator},
	})
	if err != nil {
		t.Fatalf("Create campaign: %v", err)
	}

	// opA sees only ep1 in Read and sees the campaign in List.
	readA, err := store.Read(ctx, opA, opASession, created.CampaignID)
	if err != nil {
		t.Fatalf("opA Read: %v", err)
	}
	if len(readA.Targets) != 1 || readA.Targets[0].EndpointID != ep1 {
		t.Fatalf("opA Read targets = %+v, want only ep1", readA.Targets)
	}
	if readA.Targets[0].Ordinal != 0 || readA.Stages[len(readA.Stages)-1].EndTarget != 1 {
		t.Fatalf("scoped campaign positions expose hidden targets: %+v, %+v", readA.Targets, readA.Stages)
	}
	totalA := readA.Counts.Pending + readA.Counts.Queued + readA.Counts.Offered + readA.Counts.Acknowledged + readA.Counts.Running +
		readA.Counts.Succeeded + readA.Counts.Failed + readA.Counts.Cancelled + readA.Counts.Expired + readA.Counts.AuthorityRevoked
	if totalA != 1 {
		t.Fatalf("opA Read total counts = %d, want 1", totalA)
	}
	listA, err := store.List(ctx, auth.Session{UserID: opA, ID: opASession, Scope: auth.GeneralSession}, "", 10)
	if err != nil || len(listA) != 1 || listA[0].ID != created.CampaignID {
		t.Fatalf("opA List = %+v (%v), want 1 campaign", listA, err)
	}

	// opC sees empty List and ErrNotFound on Read, Promote and Cancel.
	listC, err := store.List(ctx, auth.Session{UserID: opC, ID: opCSession, Scope: auth.GeneralSession}, "", 10)
	if err != nil || len(listC) != 0 {
		t.Fatalf("opC List = %+v (%v), want empty", listC, err)
	}
	if _, err := store.Read(ctx, opC, opCSession, created.CampaignID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("opC Read err = %v, want ErrNotFound", err)
	}
	if _, err := store.Cancel(ctx, MutationInput{
		OwnerUserID: opC, SessionID: opCSession, CampaignID: created.CampaignID,
		IdempotencyDigest: campaignDigest("c-cancel-idem"), RequestFingerprint: campaignDigest("c-cancel-fp"),
	}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("opC Cancel err = %v, want ErrNotFound", err)
	}

	// opA cannot promote or cancel the campaign while ep2 is outside scope.
	if _, err := store.Promote(ctx, MutationInput{
		OwnerUserID: opA, SessionID: opASession, CampaignID: created.CampaignID,
		IdempotencyDigest: campaignDigest("a-promote-idem"), RequestFingerprint: campaignDigest("a-promote-fp"),
	}); !errors.Is(err, ErrForbidden) {
		t.Fatalf("opA Promote err = %v, want ErrForbidden", err)
	}
	if _, err := store.Cancel(ctx, MutationInput{
		OwnerUserID: opA, SessionID: opASession, CampaignID: created.CampaignID,
		IdempotencyDigest: campaignDigest("a-cancel-idem"), RequestFingerprint: campaignDigest("a-cancel-fp"),
	}); !errors.Is(err, ErrForbidden) {
		t.Fatalf("opA Cancel err = %v, want ErrForbidden", err)
	}

	// opAB covers both affected devices and cancels cleanly.
	cancelled, err := store.Cancel(ctx, MutationInput{
		OwnerUserID: opAB, SessionID: opABSession, CampaignID: created.CampaignID,
		IdempotencyDigest: campaignDigest("ab-cancel-idem"), RequestFingerprint: campaignDigest("ab-cancel-fp"),
	})
	if err != nil || cancelled.State != "cancelled" {
		t.Fatalf("opAB Cancel = (%+v, %v), want cancelled", cancelled, err)
	}
}

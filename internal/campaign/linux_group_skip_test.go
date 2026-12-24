package campaign

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/m7kni/brewmdm-control-plane/internal/command"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

func TestGroupCampaignSkipsItsLinuxDevices(t *testing.T) {
	t.Parallel()
	harness := startCampaignDatabase(t)
	ctx := context.Background()
	ownerID, sessionID := seedCampaignOwner(ctx, t, harness)
	mac := seedCampaignEndpoint(ctx, t, harness, ownerID)
	linux := seedCampaignEndpoint(ctx, t, harness, ownerID)
	seedCampaignPolicy(ctx, t, harness, mac, 1)
	if _, err := harness.MigrationPool().Exec(ctx, `UPDATE managed_endpoints SET platform='linux', homebrew_prefix='/home/linuxbrew/.linuxbrew' WHERE id=$1`, linux); err != nil {
		t.Fatal(err)
	}
	groupID, digest := uuid.NewString(), campaignDigest("linux-group-membership")
	err := pgx.BeginFunc(ctx, harness.ApplicationPool(), func(tx pgx.Tx) error {
		for _, statement := range []struct {
			sql  string
			args []any
		}{
			{`INSERT INTO device_groups(id,name,current_revision,created_by_user_id,created_at,updated_at) VALUES($1,'Mixed group',0,$2,clock_timestamp(),clock_timestamp())`, []any{groupID, ownerID}},
			{`INSERT INTO device_group_revisions(group_id,revision,name_snapshot,membership_digest,created_by_user_id,created_at) VALUES($1,1,'Mixed group',$2,$3,clock_timestamp())`, []any{groupID, digest, ownerID}},
			{`INSERT INTO device_group_membership_spans(group_id,added_revision,endpoint_id) VALUES($1,1,$2),($1,1,$3)`, []any{groupID, mac, linux}},
			{`UPDATE device_groups SET current_revision=1 WHERE id=$1`, []any{groupID}},
		} {
			if _, err := tx.Exec(ctx, statement.sql, statement.args...); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	store := NewStore(harness.ApplicationPool(), command.NewStore(harness.ApplicationPool()))
	created, err := store.CreateResolved(ctx, CreateInput{
		OwnerUserID: ownerID, SessionID: sessionID,
		IdempotencyDigest: campaignDigest("linux-group-idempotency"), RequestFingerprint: campaignDigest("linux-group-request"),
		Operation:                  protocol.HomebrewPolicyOperationV1Install,
		Target:                     protocol.HomebrewPackageReferenceV1{Kind: protocol.HomebrewPackageKindV1Formula, Identity: "homebrew/core/sl"},
		CumulativeStageBasisPoints: []uint64{protocol.OperationCampaignV1StagedRatioBasisPointsDenominator},
	}, func(context.Context, pgx.Tx) ([]string, *GroupProvenance, error) {
		return []string{mac, linux}, &GroupProvenance{GroupID: groupID, Revision: 1, Name: "Mixed group", MembershipDigest: campaignEncodeDigest(digest)}, nil
	})
	if err != nil {
		t.Fatalf("CreateResolved() error = %v", err)
	}
	if len(created.Targets) != 1 || created.Targets[0].EndpointID != mac {
		t.Fatalf("targets = %#v, want only the Mac", created.Targets)
	}
	encoded, err := json.Marshal(created.Group)
	if err != nil || !strings.Contains(string(encoded), `"skippedTargets":[{"endpointId":"`+linux+`","reason":"platform-unsupported"}]`) {
		t.Fatalf("group = %s (%v), want the skipped Linux device", encoded, err)
	}
}

package policy

import (
	"bytes"
	"context"
	"crypto/sha256"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/apitoken"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/policyread"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

func TestExplainUsesTheSameSelectedBaselineAsSignedPolicyAndAttributesIt(t *testing.T) {
	t.Parallel()
	harness := startPolicySchema(t)
	ctx := context.Background()
	owner := seedPolicyOwner(ctx, t, harness, "owner", "general", true, true)
	device := seedPolicyEnrollment(ctx, t, harness, owner.userID)
	service := NewService(harness.ApplicationPool(), testWrappingKeyProvider(t), audit.NewPostgresAppender())

	if _, err := service.Activate(ctx, testActivationRequest(t, owner, 0, "explainer-fleet", testAuthoringInput(t, protocol.EffectivePolicyAdmissionV2Allowlist))); err != nil {
		t.Fatal(err)
	}

	groupID := uuid.New()
	digest := sha256.Sum256([]byte("explainer-group-membership"))
	if err := store.WithTx(ctx, harness.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO device_groups(id,name,current_revision,created_by_user_id,created_at,updated_at) VALUES($1,'Explainer group',1,$2,clock_timestamp(),clock_timestamp())`, groupID, owner.userID); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO device_group_revisions(group_id,revision,name_snapshot,membership_digest,created_by_user_id,created_at) VALUES($1,1,'Explainer group',$2,$3,clock_timestamp())`, groupID, digest[:], owner.userID); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO device_group_membership_spans(group_id,added_revision,endpoint_id) VALUES($1,1,$2)`, groupID, device.deviceID); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `INSERT INTO device_group_brewfile_priorities(group_id,priority,assigned_by_user_id,assigned_at) VALUES($1,10,$2,clock_timestamp())`, groupID, owner.userID)
		return err
	}); err != nil {
		t.Fatalf("seed selected group: %v", err)
	}
	input, err := NewAuthoringInput(
		protocol.EffectivePolicySectionV2{Admission: protocol.EffectivePolicyAdmissionV2Allowlist, Allowed: []string{"homebrew/core/curl"}},
		protocol.EffectivePolicySectionV2{Admission: protocol.EffectivePolicyAdmissionV2Open},
	)
	if err != nil {
		t.Fatal(err)
	}
	scoped, err := NewScopedActivationRequest(testActivationRequest(t, owner, 0, "explainer-group", input), Selector{Kind: SelectorGroup, GroupID: groupID.String(), GroupRevision: 1, GroupPriority: 10})
	if err != nil {
		t.Fatal(err)
	}
	activated, err := service.ActivateScoped(ctx, scoped)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO brewfiles(id,name,source,source_digest,authoritative,target_group_id,target_group_revision,target_group_priority,compiled_policy_revision,created_by_user_id,created_at,updated_at) VALUES($1,'Explainer Brewfile',$2,$3,false,$4,1,10,$5,$6,clock_timestamp(),clock_timestamp())`, uuid.New(), []byte("brew curl\n"), digest[:], groupID, activated.Revision, owner.userID); err != nil {
		t.Fatalf("seed contributing Brewfile: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE device_groups SET name='Renamed group', updated_at=clock_timestamp() WHERE id=$1`, groupID); err != nil {
		t.Fatalf("rename mutable group projection: %v", err)
	}

	signed, err := service.Effective(ctx, device.tokenDigest)
	if err != nil {
		t.Fatalf("Effective() error = %v", err)
	}
	decoded, err := protocol.DecodeEffectivePolicyTransportV2(signed)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO policy_application_acknowledgements(acknowledgement_id,endpoint_id,effective_revision,outcome,occurred_at_wire,occurred_at,received_at) VALUES($1,$2,$3,'applied','2026-08-28T00:00:00Z',clock_timestamp(),clock_timestamp())`, uuid.New(), device.deviceID, decoded.EffectiveRevision); err != nil {
		t.Fatalf("seed policy acknowledgement: %v", err)
	}

	explained, err := service.Explain(ctx, device.deviceID)
	if err != nil {
		t.Fatalf("Explain() error = %v", err)
	}
	if explained.BaselineRevision != decoded.BaselineRevision || explained.EffectiveRevision == nil || *explained.EffectiveRevision != decoded.EffectiveRevision {
		t.Fatalf("explainer selected baseline/effective revision %#v; signed policy=%#v", explained, decoded)
	}
	if explained.Source.Selector != "group" || explained.Source.Group == nil || explained.Source.Group.ID != groupID.String() || explained.Source.Group.Name != "Explainer group" || len(explained.Source.Brewfiles) != 1 || explained.Source.Brewfiles[0].Name != "Explainer Brewfile" {
		t.Fatalf("explanation source = %#v", explained.Source)
	}
	if explained.LastAcknowledgedAt == nil {
		t.Fatal("last acknowledgement is absent")
	}
	ownerExplained, err := service.ExplainForOwner(ctx, auth.Session{ID: owner.sessionID, UserID: owner.userID, Scope: auth.GeneralSession}, device.deviceID)
	if err != nil || ownerExplained.BaselineRevision != explained.BaselineRevision || ownerExplained.EffectiveRevision == nil || *ownerExplained.EffectiveRevision != *explained.EffectiveRevision {
		t.Fatalf("owner explanation = %#v, %v", ownerExplained, err)
	}
	t.Run("selected fleet token reads the effective policy and revisions", func(t *testing.T) {
		tokens, err := apitoken.NewService(harness.ApplicationPool())
		if err != nil {
			t.Fatal(err)
		}
		issuer := auth.Session{ID: owner.sessionID, UserID: owner.userID, Scope: auth.GeneralSession}
		minted, err := tokens.EnableReadScopes().Mint(ctx, issuer, apitoken.MintInput{
			Name: "Policy reader", ExpiresAt: time.Now().Add(time.Hour), Actions: []string{"policy:read"},
			Scope: &apitoken.ActionScope{Kind: "fleet"},
		})
		if err != nil {
			t.Fatal(err)
		}
		session, err := tokens.AdmitSelected(ctx, minted.Secret, "policy:read", "GET /api/v1/devices/{deviceId}/effective-policy")
		if err != nil {
			t.Fatal(err)
		}
		got, err := service.ExplainForOwner(ctx, session, device.deviceID)
		if err != nil || got.BaselineRevision != decoded.BaselineRevision || got.Source.Group == nil || got.Source.Group.ID != groupID.String() {
			t.Fatalf("wrong selected policy explanation: %v", err)
		}
		limits, err := adminapi.LimitsV1()
		if err != nil {
			t.Fatal(err)
		}
		reads := policyread.NewService(harness.ApplicationPool(), limits.PageItems, limits.ResponseBytes)
		page, err := reads.ListRevisions(ctx, session, "")
		if err != nil || len(page.Items) == 0 || page.Items[0].Policy.Revision == 0 {
			t.Fatalf("missing fleet policy revisions: %v", err)
		}
	})
	var curlEntry *EffectivePolicyExplanationEntry
	for index := range explained.Entries {
		entry := &explained.Entries[index]
		if entry.Path == "formulae.allowed[0]" {
			curlEntry = entry
			break
		}
	}
	if curlEntry == nil || !bytes.Equal(curlEntry.Value, []byte(`"homebrew/core/curl"`)) || curlEntry.Source.PolicyRevision != decoded.BaselineRevision || curlEntry.Source.Group == nil || curlEntry.Source.Group.ID != groupID.String() || curlEntry.Source.Group.Name != "Explainer group" || len(curlEntry.Source.Brewfiles) != 1 {
		t.Fatalf("curl entry = %#v", curlEntry)
	}
}

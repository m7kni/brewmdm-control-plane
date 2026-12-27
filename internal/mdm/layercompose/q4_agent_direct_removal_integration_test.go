package layercompose

import (
	"errors"
	"fmt"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiles"
)

const agentDirectRemovalIdentifier = "com.example.agent.direct-removal"

func agentDirectProfile(t *testing.T) []byte {
	t.Helper()
	return agentProfile(t, agentDirectRemovalIdentifier, "Direct removal", map[string]any{"PayloadType": "com.apple.MCX", "dontAllowFDEDisable": true})
}

func (f agentProfileFixture) removalAuditRows(t *testing.T) int {
	t.Helper()
	var rows int
	if err := f.h.AdminPool().QueryRow(t.Context(), `SELECT count(*) FROM audit_events WHERE event_type='mdm.profile-removal.requested'`).Scan(&rows); err != nil {
		t.Fatal(err)
	}
	return rows
}

func (f agentProfileFixture) assertNotRemoved(t *testing.T) {
	t.Helper()
	var present bool
	if err := f.h.AdminPool().QueryRow(t.Context(), `SELECT desired_present FROM mdm_profile_assignments WHERE enrolment_id=$1 AND profile_identifier=$2`, f.target, agentDirectRemovalIdentifier).Scan(&present); err != nil || !present {
		t.Fatalf("refused removal changed the assignment: present=%t err=%v", present, err)
	}
	var commands int
	if err := f.h.AdminPool().QueryRow(t.Context(), `SELECT count(*) FROM mdm_commands WHERE request_type='RemoveProfile'`).Scan(&commands); err != nil || commands != 0 {
		t.Fatalf("refused removal queued a command: rows=%d err=%v", commands, err)
	}
	if rows := f.removalAuditRows(t); rows != 0 {
		t.Fatalf("refused removal wrote %d audit rows", rows)
	}
}

func TestAgentRemovesDirectProfile(t *testing.T) {
	t.Parallel()
	for _, adapter := range []bool{false, true} {
		t.Run(fmt.Sprintf("layer-adapter-%t", adapter), func(t *testing.T) {
			f := newAgentProfileFixture(t, false)
			ctx, session, actor := f.admit(t, f.owner)
			enrolment := f.target.String()
			if _, err := f.service.Upload(ctx, session, enrolment, agentDirectProfile(t), "agent-direct-upload-key"); err != nil {
				t.Fatalf("direct upload: %v", err)
			}
			// A present agent receipt cannot become absent while it still names a profile.
			if _, err := f.h.MigrationPool().Exec(t.Context(), `UPDATE mdm_profile_intent_receipts SET desired_present=false WHERE agent_use_id=$1`, actor.UseID); err == nil {
				t.Fatal("an absent agent receipt naming a desired profile was accepted")
			}
			if adapter {
				validator, err := profiles.NewValidator(1 << 20)
				if err != nil {
					t.Fatal(err)
				}
				f.service.SetLayerAdapter(NewAuthoring(f.h.ApplicationPool(), validator, nil))
			}
			removed, err := f.service.Remove(ctx, session, enrolment, agentDirectRemovalIdentifier, "agent-direct-remove-key")
			if err != nil || removed.CommandUUID == "" || removed.State != "imperative_remove_pending" || removed.LayerAssignmentID != "" {
				t.Fatalf("agent direct removal: %+v %v", removed, err)
			}
			replay, err := f.service.Remove(ctx, session, enrolment, agentDirectRemovalIdentifier, "agent-direct-remove-key")
			if err != nil || replay.CommandUUID != removed.CommandUUID {
				t.Fatalf("agent direct removal replay: %+v %v", replay, err)
			}
			var actorUser, authority string
			var sessionAbsent, desiredPresent, desiredProfileAbsent bool
			var use uuid.UUID
			if err := f.h.AdminPool().QueryRow(t.Context(), `SELECT receipt.actor_user_id::text,receipt.actor_session_id IS NULL,receipt.agent_use_id,receipt.authority,receipt.desired_present,receipt.desired_profile_id IS NULL
FROM mdm_profile_assignments assignment JOIN mdm_profile_intent_receipts receipt ON receipt.id=assignment.authority_receipt_id
WHERE assignment.enrolment_id=$1 AND assignment.profile_identifier=$2`, f.target, agentDirectRemovalIdentifier).Scan(&actorUser, &sessionAbsent, &use, &authority, &desiredPresent, &desiredProfileAbsent); err != nil {
				t.Fatal(err)
			}
			if actorUser != f.owner.UserID || !sessionAbsent || use != actor.UseID || authority != "operations.create" || desiredPresent || !desiredProfileAbsent {
				t.Fatalf("receipt actor=%s sessionAbsent=%t use=%s authority=%s present=%t profileAbsent=%t", actorUser, sessionAbsent, use, authority, desiredPresent, desiredProfileAbsent)
			}
			var linked int
			if err := f.h.AdminPool().QueryRow(t.Context(), `SELECT count(*) FROM audit_events event
JOIN api_agent_domain_events link ON link.event_id=event.id
JOIN api_token_audit_events agent_use ON agent_use.id=link.use_event_id
WHERE event.event_type='mdm.profile-removal.requested' AND event.actor_user_id=$1 AND event.subject_id=$2
AND event.data->>'commandUuid'=$3 AND event.data->>'payloadIdentifier'=$4 AND agent_use.id=$5 AND agent_use.actor_token_id=$6`,
				f.owner.UserID, f.target, removed.CommandUUID, agentDirectRemovalIdentifier, actor.UseID, actor.TokenID).Scan(&linked); err != nil || linked != 1 {
				t.Fatalf("removal audit naming the Owner and credential: rows=%d err=%v", linked, err)
			}
			if rows := f.removalAuditRows(t); rows != 1 {
				t.Fatalf("removal and replay wrote %d audit rows, want 1", rows)
			}
		})
	}
}

func TestAgentDirectRemovalRefusals(t *testing.T) {
	t.Parallel()
	t.Run("read-only grant", func(t *testing.T) {
		f := newAgentProfileFixture(t, false)
		ctx, session, _ := f.admit(t, f.owner)
		if _, err := f.service.Upload(ctx, session, f.target.String(), agentDirectProfile(t), "agent-direct-upload-key"); err != nil {
			t.Fatal(err)
		}
		readOnly := session
		readOnly.AgentGrant = &auth.AgentGrant{TokenID: session.AgentGrant.TokenID, UseID: session.AgentGrant.UseID, Capability: authz.OperationsRead}
		if _, err := f.service.Remove(ctx, readOnly, f.target.String(), agentDirectRemovalIdentifier, "agent-direct-readonly-key"); !errors.Is(err, profiles.ErrForbidden) {
			t.Fatalf("read-only grant removal: %v", err)
		}
		f.assertNotRemoved(t)
	})
	t.Run("reserved identifier", func(t *testing.T) {
		f := newAgentProfileFixture(t, false)
		ctx, session, _ := f.admit(t, f.owner)
		if _, err := f.service.Upload(ctx, session, f.target.String(), agentDirectProfile(t), "agent-direct-upload-key"); err != nil {
			t.Fatal(err)
		}
		if _, err := f.service.Remove(ctx, session, f.target.String(), "app.brewmdm.enrollment", "agent-direct-arbitrary-key"); !errors.Is(err, profiles.ErrForbidden) {
			t.Fatalf("reserved identifier removal: %v", err)
		}
		f.assertNotRemoved(t)
	})
	t.Run("FileVault editor profile without a live Owner", func(t *testing.T) {
		f := newAgentProfileFixture(t, false)
		ctx, session, _ := f.admit(t, f.owner)
		delivered, err := f.service.Upload(ctx, session, f.target.String(), agentDirectProfile(t), "agent-direct-upload-key")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.h.MigrationPool().Exec(t.Context(), `UPDATE mdm_profiles SET source='editor_filevault' WHERE id=$1`, delivered.ProfileID); err != nil {
			t.Fatal(err)
		}
		if _, err := f.h.MigrationPool().Exec(t.Context(), `UPDATE access_assignments SET role='operator' WHERE user_id=$1`, f.owner.UserID); err != nil {
			t.Fatal(err)
		}
		if _, err := f.service.Remove(ctx, session, f.target.String(), agentDirectRemovalIdentifier, "agent-direct-filevault-key"); !errors.Is(err, profiles.ErrForbidden) {
			t.Fatalf("FileVault editor profile removal without an Owner: %v", err)
		}
		f.assertNotRemoved(t)
		if _, err := f.h.MigrationPool().Exec(t.Context(), `UPDATE access_assignments SET role='owner' WHERE user_id=$1`, f.owner.UserID); err != nil {
			t.Fatal(err)
		}
		removed, err := f.service.Remove(ctx, session, f.target.String(), agentDirectRemovalIdentifier, "agent-direct-filevault-key")
		if err != nil || removed.CommandUUID == "" {
			t.Fatalf("FileVault editor profile removal by the Owner's credential: %+v %v", removed, err)
		}
	})
}

// A profile BrewMDM never assigned can be removed by an Owner in a browser, and
// so by the Owner's credential.
func TestAgentRemovesAnUnassignedProfile(t *testing.T) {
	t.Parallel()
	f := newAgentProfileFixture(t, false)
	ctx, session, actor := f.admit(t, f.owner)
	removed, err := f.service.Remove(ctx, session, f.target.String(), "com.example.never-assigned", "agent-direct-unassigned-key")
	if err != nil || removed.CommandUUID == "" {
		t.Fatalf("unassigned profile removal: %+v %v", removed, err)
	}
	var linked int
	if err := f.h.AdminPool().QueryRow(t.Context(), `SELECT count(*) FROM audit_events event JOIN api_agent_domain_events link ON link.event_id=event.id
WHERE link.use_event_id=$1 AND event.actor_user_id=$2 AND event.data->>'commandUuid'=$3`, actor.UseID, f.owner.UserID, removed.CommandUUID).Scan(&linked); err != nil || linked != 1 {
		t.Fatalf("removal audit naming the Owner and the use: rows=%d err=%v", linked, err)
	}
}

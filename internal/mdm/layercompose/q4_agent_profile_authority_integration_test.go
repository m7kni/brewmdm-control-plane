package layercompose

import (
	"context"
	"errors"
	"fmt"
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

const agentProfileSecretMarker = "agent-fixture-wifi-key-value"

type agentProfileFixture struct {
	h       *testdb.Harness
	service *profiles.Service
	tokens  *apitoken.Service
	owner   auth.Session
	target  uuid.UUID
}

func newAgentProfileFixture(t *testing.T, layered bool) agentProfileFixture {
	t.Helper()
	h := layerHarness(t)
	target := layerEnrolment(t, h)
	if _, err := h.ApplicationPool().Exec(t.Context(), "INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES($1,8191)", target); err != nil {
		t.Fatal(err)
	}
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
	return agentProfileFixture{h: h, service: service, tokens: tokens, owner: layerSession(t, h, "owner"), target: target}
}

func (f agentProfileFixture) admit(t *testing.T, owner auth.Session) (context.Context, auth.Session, apitoken.Actor) {
	t.Helper()
	return f.admitFor(t, owner, "POST /api/v1/mdm/profiles")
}

func (f agentProfileFixture) admitFor(t *testing.T, owner auth.Session, operation string) (context.Context, auth.Session, apitoken.Actor) {
	t.Helper()
	minted, err := f.tokens.Mint(t.Context(), owner, apitoken.MintInput{Name: "agent profile fixture", Scopes: []apitoken.Scope{apitoken.AgentOperations}, ExpiresAt: time.Now().Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	actor, err := f.tokens.AdmitAgent(t.Context(), minted.Secret, operation)
	if err != nil {
		t.Fatal(err)
	}
	session := auth.Session{UserID: actor.MintedByUserID, AgentGrant: &auth.AgentGrant{TokenID: uuid.MustParse(actor.TokenID), UseID: actor.UseID, Capability: authz.OperationsCreate}}
	return audit.WithAgentUse(auth.WithAdmittedAgent(t.Context(), session), actor.UseID), session, actor
}

func agentProfile(t *testing.T, identifier, displayName string, payload map[string]any) []byte {
	t.Helper()
	content := map[string]any{"PayloadVersion": 1, "PayloadIdentifier": identifier + ".payload", "PayloadUUID": uuid.NewString()}
	for key, value := range payload {
		content[key] = value
	}
	raw, err := plist.Marshal(map[string]any{
		"PayloadType": "Configuration", "PayloadVersion": 1, "PayloadIdentifier": identifier,
		"PayloadUUID": uuid.NewString(), "PayloadDisplayName": displayName, "PayloadScope": "System",
		"PayloadContent": []any{content},
	})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestOwnerIssuedAgentProfileParity(t *testing.T) {
	t.Parallel()
	for _, layered := range []bool{false, true} {
		t.Run(fmt.Sprintf("layered-%t", layered), func(t *testing.T) {
			f := newAgentProfileFixture(t, layered)
			ctx, session, actor := f.admit(t, f.owner)
			enrolment := f.target.String()
			fileVault := agentProfile(t, "com.example.agent.filevault-control", "FileVault control", map[string]any{"PayloadType": "com.apple.MCX", "dontAllowFDEDisable": true})
			wifi := agentProfile(t, "com.example.agent.wifi", "Wi-Fi", map[string]any{"PayloadType": "com.apple.wifi.managed", "SSID_STR": "agent-fixture", "EncryptionType": "WPA2", "Password": agentProfileSecretMarker})
			for name, raw := range map[string][]byte{"managed": q4Profile(), "filevault-control": fileVault, "wifi": wifi} {
				first, err := f.service.Upload(ctx, session, enrolment, raw, "agent-create-"+name+"-key")
				if err != nil {
					t.Fatalf("%s create without a pin: %v", name, err)
				}
				replay, err := f.service.Upload(ctx, session, enrolment, raw, "agent-create-"+name+"-key")
				if err != nil || replay.ProfileID != first.ProfileID || replay.Generation != first.Generation || replay.LayerRevision != first.LayerRevision {
					t.Fatalf("%s replay: %+v %v", name, replay, err)
				}
			}
			replacement := agentProfile(t, "com.example.agent.filevault-control", "FileVault control replaced", map[string]any{"PayloadType": "com.apple.MCX", "dontAllowFDEDisable": false})
			replaced, err := f.service.Upload(ctx, session, enrolment, replacement, "agent-replace-filevault-key")
			if err != nil || replaced.DisplayName != "FileVault control replaced" {
				t.Fatalf("replace a settings-controlling profile: %+v %v", replaced, err)
			}
			escrow := agentProfile(t, "com.example.agent.escrow", "Escrow", map[string]any{"PayloadType": "com.apple.MCX.FileVault2", "Enable": "On"})
			var refused *profiles.ErrRefusedPayloadType
			if _, err := f.service.Upload(ctx, session, enrolment, escrow, "agent-refused-escrow-key"); !errors.As(err, &refused) {
				t.Fatalf("the Owner raw upload refusal must also bind an agent: %v", err)
			}
			var linked int
			query := `SELECT count(*) FROM audit_events event JOIN api_agent_domain_events link ON link.event_id=event.id JOIN api_token_audit_events agent_use ON agent_use.id=link.use_event_id WHERE agent_use.actor_user_id=$1 AND agent_use.actor_token_id=$2`
			if layered {
				query = `SELECT count(*) FROM mdm_layer_assignment_revisions revision JOIN api_token_audit_events agent_use ON agent_use.id=revision.agent_use_id WHERE revision.actor_user_id=$1 AND agent_use.actor_user_id=$1 AND agent_use.actor_token_id=$2`
			}
			if err := f.h.AdminPool().QueryRow(ctx, query, f.owner.UserID, actor.TokenID).Scan(&linked); err != nil || linked == 0 {
				t.Fatalf("audit does not name the Owner and credential: rows=%d err=%v", linked, err)
			}
			var leaked int
			if err := f.h.AdminPool().QueryRow(ctx, `SELECT (SELECT count(*) FROM audit_events event WHERE event::text LIKE '%'||$1||'%')+(SELECT count(*) FROM api_token_audit_events agent_use WHERE agent_use::text LIKE '%'||$1||'%')`, agentProfileSecretMarker).Scan(&leaked); err != nil || leaked != 0 {
				t.Fatalf("payload secret reached an audit record: rows=%d err=%v", leaked, err)
			}
			if !layered {
				return
			}
			removed, err := f.service.Remove(ctx, session, enrolment, "com.example.agent.wifi", "agent-remove-wifi-key")
			if err != nil || removed.LayerAssignmentID == "" {
				t.Fatalf("agent removal: %+v %v", removed, err)
			}
			again, err := f.service.Remove(ctx, session, enrolment, "com.example.agent.wifi", "agent-remove-wifi-key")
			if err != nil || again.LayerRevision != removed.LayerRevision {
				t.Fatalf("agent removal replay: %+v %v", again, err)
			}
			var use uuid.UUID
			if err := f.h.AdminPool().QueryRow(ctx, `SELECT agent_use_id FROM mdm_layer_assignment_revisions WHERE assignment_id=$1 AND revision=$2 AND state='retracted' AND actor_user_id=$3`, removed.LayerAssignmentID, removed.LayerRevision, f.owner.UserID).Scan(&use); err != nil || use != actor.UseID {
				t.Fatalf("removal attribution: %v", err)
			}
			restored, err := f.service.Upload(ctx, session, enrolment, wifi, "agent-recreate-wifi-key")
			if err != nil || restored.LayerRevision != removed.LayerRevision+1 {
				t.Fatalf("recreate after removal: %+v %v", restored, err)
			}
		})
	}
}

func TestAgentProfileAuthorityRefusesNarrowerCredentials(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name   string
		revoke func(*testing.T, agentProfileFixture, auth.Session, apitoken.Actor)
	}{
		{"scoped", func(t *testing.T, f agentProfileFixture, _ auth.Session, actor apitoken.Actor) {
			if _, err := f.h.MigrationPool().Exec(t.Context(), `UPDATE api_token_scopes SET scope='fleet-config:export' WHERE token_id=$1`, actor.TokenID); err != nil {
				t.Fatal(err)
			}
		}},
		{"revoked", func(t *testing.T, f agentProfileFixture, owner auth.Session, actor apitoken.Actor) {
			if err := f.tokens.Revoke(t.Context(), owner, actor.TokenID); err != nil {
				t.Fatal(err)
			}
		}},
		{"issuer-demoted-below-admin", func(t *testing.T, f agentProfileFixture, owner auth.Session, _ apitoken.Actor) {
			// Issue #89 (07-credential-lifecycle.md): losing both Owner and Admin ends the grant.
			if _, err := f.h.MigrationPool().Exec(t.Context(), `UPDATE access_assignments SET role='operator' WHERE user_id=$1`, owner.UserID); err != nil {
				t.Fatal(err)
			}
		}},
		{"owner-disabled", func(t *testing.T, f agentProfileFixture, owner auth.Session, _ apitoken.Actor) {
			if _, err := f.h.MigrationPool().Exec(t.Context(), `UPDATE users SET state='disabled' WHERE id=$1`, owner.UserID); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		for _, layered := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/layered-%t", tc.name, layered), func(t *testing.T) {
				f := newAgentProfileFixture(t, layered)
				issuer := layerSession(t, f.h, "owner")
				ctx, session, actor := f.admit(t, issuer)
				enrolment := f.target.String()
				if _, err := f.service.Upload(ctx, session, enrolment, q4Profile(), "agent-before-loss-key"); err != nil {
					t.Fatalf("control upload before authority was lost: %v", err)
				}
				tc.revoke(t, f, issuer, actor)
				changed := agentProfile(t, "com.example.layer-adapter", "Changed after loss", map[string]any{"PayloadType": "com.apple.MCX", "dontAllowFDEDisable": true})
				if _, err := f.service.Upload(ctx, session, enrolment, changed, "agent-after-loss-key"); !errors.Is(err, profiles.ErrForbidden) {
					t.Fatalf("upload after loss: %v", err)
				}
				if _, err := f.service.Remove(ctx, session, enrolment, "com.example.layer-adapter", "agent-remove-after-loss"); !errors.Is(err, profiles.ErrForbidden) {
					t.Fatalf("removal after loss: %v", err)
				}
			})
		}
	}
}

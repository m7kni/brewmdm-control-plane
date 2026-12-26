package declarative

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/apitoken"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	mdmcommand "github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/updateenforcement"
)

// operatorAgentGrant issues an agent credential from the fixture Owner's fresh
// native session. Each admit is one credential use, as one HTTP request is.
type operatorAgentGrant struct {
	tokens *apitoken.Service
	secret string
	token  string
}

func newOperatorAgentGrant(t *testing.T, fixture operatorFixture) operatorAgentGrant {
	t.Helper()
	tokens, err := apitoken.NewService(fixture.harness.ApplicationPool())
	if err != nil {
		t.Fatal(err)
	}
	minted, err := tokens.Mint(t.Context(), fixture.session, apitoken.MintInput{Name: "declaration agent", Scopes: []apitoken.Scope{apitoken.AgentOperations}, ExpiresAt: time.Now().Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	return operatorAgentGrant{tokens: tokens, secret: minted.Secret, token: minted.Token.ID}
}

func (grant operatorAgentGrant) admit(t *testing.T, route string) (context.Context, auth.Session, uuid.UUID) {
	t.Helper()
	actor, err := grant.tokens.AdmitAgent(t.Context(), grant.secret, route)
	if err != nil {
		t.Fatal(err)
	}
	session := auth.Session{UserID: actor.MintedByUserID, AgentGrant: &auth.AgentGrant{TokenID: uuid.MustParse(actor.TokenID), UseID: actor.UseID, Capability: authz.OperationsCreate}}
	return audit.WithAgentUse(auth.WithAdmittedAgent(t.Context(), session), actor.UseID), session, actor.UseID
}

// The agent saves, assigns and unassigns as its issuing Owner would, and each
// committed audit event is linked to the exact credential use that caused it.
func TestOperatorAgentGrantHasOwnerParityWithAttributedEffects(t *testing.T) {
	t.Parallel()
	fixture := newOperatorFixture(t, true)
	service := newOperatorFixtureService(fixture)
	grant := newOperatorAgentGrant(t, fixture)
	linked := func(use uuid.UUID, eventType string, want int) {
		t.Helper()
		var n int
		if err := fixture.harness.ApplicationPool().QueryRow(t.Context(), `SELECT count(*) FROM api_agent_domain_events d
JOIN audit_events a ON a.id=d.event_id JOIN api_token_audit_events u ON u.id=d.use_event_id
WHERE d.use_event_id=$1 AND a.event_type=$2 AND a.actor_user_id=$3 AND u.actor_user_id=$3 AND u.actor_token_id=$4`, use, eventType, fixture.session.UserID, grant.token).Scan(&n); err != nil || n != want {
			t.Fatalf("%s events linked to the use=%d, want %d (%v)", eventType, n, want, err)
		}
	}

	browser, err := service.Save(t.Context(), fixture.session, OperatorSaveRequest{DeclarationClass: "activation", DeclarationType: "com.apple.activation.simple", Identifier: "com.example.browser", Payload: []byte(`{"StandardConfigurations":[]}`), EnrolmentIDs: []string{fixture.enrolmentA.String()}}, "browser-save-key-0001")
	if err != nil || browser.Status != 200 {
		t.Fatalf("browser control save: %#v %v", browser, err)
	}
	ctx, agent, use := grant.admit(t, "POST /api/v1/mdm/declarations")
	saved, err := service.Save(ctx, agent, OperatorSaveRequest{DeclarationClass: "activation", DeclarationType: "com.apple.activation.simple", Identifier: "com.example.agent", Payload: []byte(`{"StandardConfigurations":[]}`), EnrolmentIDs: []string{fixture.enrolmentA.String()}}, "agent-save-key-00001")
	if err != nil || saved.Status != browser.Status {
		t.Fatalf("agent save: %#v %v, want the browser status %d", saved, err, browser.Status)
	}
	linked(use, "mdm.declaration.saved", 1)
	var body struct {
		DeclarationID string `json:"declarationId"`
	}
	if err := json.Unmarshal(saved.Body, &body); err != nil || body.DeclarationID == "" {
		t.Fatalf("agent save body %s: %v", saved.Body, err)
	}
	// A replay of the same key returns the stored response and adds no effect.
	ctx, agent, replayUse := grant.admit(t, "POST /api/v1/mdm/declarations")
	replayed, err := service.Save(ctx, agent, OperatorSaveRequest{DeclarationClass: "activation", DeclarationType: "com.apple.activation.simple", Identifier: "com.example.agent", Payload: []byte(`{"StandardConfigurations":[]}`), EnrolmentIDs: []string{fixture.enrolmentA.String()}}, "agent-save-key-00001")
	if err != nil || string(replayed.Body) != string(saved.Body) {
		t.Fatalf("agent replay: %#v %v", replayed, err)
	}
	linked(replayUse, "mdm.declaration.saved", 0)

	ctx, agent, use = grant.admit(t, "POST /api/v1/mdm/declarations/assignments")
	if result, err := service.Assign(ctx, agent, body.DeclarationID, fixture.enrolmentB.String(), "agent-assign-key-0001"); err != nil || result.Status != 200 {
		t.Fatalf("agent assign: %#v %v", result, err)
	}
	linked(use, "mdm.declaration.assigned", 1)
	ctx, agent, use = grant.admit(t, "POST /api/v1/mdm/declarations/unassignments")
	if result, err := service.Unassign(ctx, agent, body.DeclarationID, fixture.enrolmentA.String(), "agent-unassign-key-01"); err != nil || result.Status != 200 {
		t.Fatalf("agent unassign: %#v %v", result, err)
	}
	linked(use, "mdm.declaration.unassigned", 1)
	var assigned []string
	rows, err := fixture.harness.ApplicationPool().Query(t.Context(), `SELECT enrolment_id::text FROM mdm_declaration_assignments WHERE declaration_id=$1`, body.DeclarationID)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			t.Fatal(err)
		}
		assigned = append(assigned, id)
	}
	rows.Close()
	if len(assigned) != 1 || assigned[0] != fixture.enrolmentB.String() {
		t.Fatalf("assignments after agent assign and unassign: %v, want only %s", assigned, fixture.enrolmentB)
	}
}

// Revocation, a narrowed scope and loss of Owner authority after admission
// are each refused inside the mutation transaction, with nothing written.
func TestOperatorAgentGrantRefusesAfterAuthorityIsLost(t *testing.T) {
	t.Parallel()
	for _, loss := range []struct{ name, query string }{
		{"revoked", ""},
		{"scoped", `UPDATE api_token_scopes SET scope='fleet-config:export' WHERE token_id=$1`},
		{"issuer-demoted-below-admin", `UPDATE access_assignments SET role='operator' WHERE user_id=(SELECT created_by_user_id FROM api_tokens WHERE id=$1)`},
		{"owner-disabled", `UPDATE users SET state='disabled' WHERE id=(SELECT created_by_user_id FROM api_tokens WHERE id=$1)`},
	} {
		t.Run(loss.name, func(t *testing.T) {
			fixture := newOperatorFixture(t, true)
			declaration := seedOperatorDeclaration(t, fixture)
			service := newOperatorFixtureService(fixture)
			grant := newOperatorAgentGrant(t, fixture)
			ctx, agent, _ := grant.admit(t, "POST /api/v1/mdm/declarations")
			if err := service.AuthorizeMutation(ctx, agent); err != nil {
				t.Fatalf("preliminary authority before the loss: %v", err)
			}
			if loss.query == "" {
				if err := grant.tokens.Revoke(t.Context(), fixture.session, grant.token); err != nil {
					t.Fatal(err)
				}
			} else if _, err := fixture.harness.MigrationPool().Exec(t.Context(), loss.query, grant.token); err != nil {
				t.Fatal(err)
			}
			before := operatorEffects(t, fixture)
			if _, err := service.Save(ctx, agent, OperatorSaveRequest{DeclarationClass: "activation", DeclarationType: "com.apple.activation.simple", Identifier: "com.example.lost", Payload: []byte(`{"StandardConfigurations":[]}`), EnrolmentIDs: []string{fixture.enrolmentB.String()}}, "agent-lost-save-0001"); !errors.Is(err, ErrOperatorForbidden) {
				t.Errorf("save after loss: %v, want forbidden", err)
			}
			if _, err := service.Assign(ctx, agent, declaration.String(), fixture.enrolmentB.String(), "agent-lost-assign-01"); !errors.Is(err, ErrOperatorForbidden) {
				t.Errorf("assign after loss: %v, want forbidden", err)
			}
			if _, err := service.Unassign(ctx, agent, declaration.String(), fixture.enrolmentA.String(), "agent-lost-unassign1"); !errors.Is(err, ErrOperatorForbidden) {
				t.Errorf("unassign after loss: %v, want forbidden", err)
			}
			requireOperatorEffectsUnchanged(t, fixture, before)
		})
	}
}

// A grant acknowledges a later update deadline as its Owner can: only for the
// exact obligation it was shown, and with its use on the record.
func TestOperatorAgentGrantAcknowledgesDeadlines(t *testing.T) {
	t.Parallel()
	fixture := newOperatorFixture(t, true)
	service := newOperatorFixtureService(fixture)
	grant := newOperatorAgentGrant(t, fixture)
	save := func(request OperatorSaveRequest, key string) (uuid.UUID, OperatorResult, error) {
		ctx, agent, use := grant.admit(t, "POST /api/v1/mdm/declarations")
		request.DeclarationClass, request.DeclarationType, request.Identifier = "configuration", "com.apple.configuration.softwareupdate.enforcement.specific", "com.example.agent.ack"
		result, err := service.Save(ctx, agent, request, key)
		return use, result, err
	}
	_, created, err := save(OperatorSaveRequest{Payload: []byte(`{"TargetOSVersion":"27.1","TargetLocalDateTime":"2026-12-01T18:00:00"}`), EnrolmentIDs: []string{fixture.enrolmentB.String()}}, "agent-ack-create-0001")
	if err != nil {
		t.Fatal(err)
	}
	var body struct{ DeclarationID string }
	if err := json.Unmarshal(created.Body, &body); err != nil || body.DeclarationID == "" {
		t.Fatalf("created declaration: %s %v", created.Body, err)
	}
	later := OperatorSaveRequest{DeclarationID: body.DeclarationID, Payload: []byte(`{"TargetOSVersion":"27.1","TargetLocalDateTime":"2026-12-20T18:00:00"}`)}
	var conflict *updateenforcement.Conflict
	if _, _, err := save(later, "agent-ack-extend-0001"); !errors.As(err, &conflict) || len(conflict.Required) != 1 {
		t.Fatalf("unacknowledged extension: %v, want the exact obligation", err)
	}
	later.DeadlineAcknowledgements = []updateenforcement.Acknowledgement{{Extension: conflict.Required[0], MutationFingerprint: conflict.MutationFingerprint, Reason: "Maintenance window approved for this device"}}
	use, _, err := save(later, "agent-ack-extend-0001")
	if err != nil {
		t.Fatalf("acknowledged extension: %v", err)
	}
	var rows int
	if err := fixture.harness.ApplicationPool().QueryRow(t.Context(), `SELECT count(*) FROM mdm_update_deadline_acknowledgements WHERE agent_use_id=$1 AND session_id IS NULL AND actor_user_id=$2 AND enrolment_id=$3 AND mutation_fingerprint=$4`, use, fixture.session.UserID, fixture.enrolmentB, conflict.MutationFingerprint).Scan(&rows); err != nil || rows != 1 {
		t.Fatalf("acknowledgements naming the Owner and the use=%d (%v), want 1", rows, err)
	}
}

// Enabling declarative management is open to a grant: the command and audit
// event match the issuing Owner's, and the use is linked to the queued command.
func TestOperatorAgentGrantEnablesDeclarativeManagement(t *testing.T) {
	t.Parallel()
	fixture := newOperatorFixture(t, true)
	service := newOperatorFixtureService(fixture)
	grant := newOperatorAgentGrant(t, fixture)
	browser, err := service.Enable(t.Context(), fixture.session, fixture.enrolmentA.String(), "browser-enable-key-01")
	if err != nil || browser.Status != 202 {
		t.Fatalf("browser enable: %#v %v", browser, err)
	}
	ctx, agent, use := grant.admit(t, "POST /api/v1/mdm/enrolments/{enrolmentId}/declarative-management")
	enabled, err := service.Enable(ctx, agent, fixture.enrolmentB.String(), "agent-enable-key-0001")
	if err != nil || enabled.Status != browser.Status {
		t.Fatalf("agent enable: %#v %v, want the browser status %d", enabled, err, browser.Status)
	}
	var body struct {
		CommandUUID string `json:"commandUuid"`
	}
	if err := json.Unmarshal(enabled.Body, &body); err != nil || body.CommandUUID == "" {
		t.Fatalf("agent enable body %s: %v", enabled.Body, err)
	}
	pool := fixture.harness.ApplicationPool()
	var resource string
	if err := pool.QueryRow(t.Context(), `SELECT resource_id::text FROM api_agent_resource_effects WHERE use_event_id=$1`, use).Scan(&resource); err != nil || resource != body.CommandUUID {
		t.Fatalf("enable attributed to %q (%v), want command %s", resource, err, body.CommandUUID)
	}
	var linked int
	if err := pool.QueryRow(t.Context(), `SELECT count(*) FROM api_agent_domain_events d JOIN audit_events a ON a.id=d.event_id WHERE d.use_event_id=$1 AND a.event_type='mdm.declarative.enablement-requested' AND a.actor_user_id=$2`, use, fixture.session.UserID).Scan(&linked); err != nil || linked != 1 {
		t.Fatalf("enablement events linked to the use=%d (%v), want 1 naming the issuing Owner", linked, err)
	}
}

// A revoked grant, or one whose issuer was demoted or disabled, is refused enabling declarative
// management inside the mutation transaction, with nothing written.
func TestOperatorAgentGrantEnableRefusedAfterAuthorityIsLost(t *testing.T) {
	t.Parallel()
	for _, loss := range []struct{ name, query string }{
		{"revoked", ""},
		{"issuer-demoted-below-admin", `UPDATE access_assignments SET role='operator' WHERE user_id=(SELECT created_by_user_id FROM api_tokens WHERE id=$1)`},
		{"owner-disabled", `UPDATE users SET state='disabled' WHERE id=(SELECT created_by_user_id FROM api_tokens WHERE id=$1)`},
	} {
		t.Run(loss.name, func(t *testing.T) {
			fixture := newOperatorFixture(t, false)
			service := newOperatorFixtureService(fixture)
			grant := newOperatorAgentGrant(t, fixture)
			ctx, agent, _ := grant.admit(t, "POST /api/v1/mdm/enrolments/{enrolmentId}/declarative-management")
			if loss.query == "" {
				if err := grant.tokens.Revoke(t.Context(), fixture.session, grant.token); err != nil {
					t.Fatal(err)
				}
			} else if _, err := fixture.harness.MigrationPool().Exec(t.Context(), loss.query, grant.token); err != nil {
				t.Fatal(err)
			}
			before := operatorEffects(t, fixture)
			if _, err := service.Enable(ctx, agent, fixture.enrolmentA.String(), "agent-lost-enable-001"); !errors.Is(err, ErrOperatorForbidden) {
				t.Errorf("enable after loss: %v, want forbidden", err)
			}
			requireOperatorEffectsUnchanged(t, fixture, before)
		})
	}
}

func TestEnableDeliveryCredentialAndSyncDebt(t *testing.T) {
	fixture := newOperatorFixture(t, true)
	grant := newOperatorAgentGrant(t, fixture)
	ctx, agent, use := grant.admit(t, "POST /api/v1/mdm/enrolments/{enrolmentId}/declarative-management")
	id := fixture.enrolmentB
	enabled, err := newOperatorFixtureService(fixture).Enable(ctx, agent, id.String(), "agent-enable-key-0002")
	if err != nil {
		t.Fatal(err)
	}
	var body struct {
		CommandUUID string `json:"commandUuid"`
	}
	if err := json.Unmarshal(enabled.Body, &body); err != nil {
		t.Fatal(err)
	}
	pool := fixture.harness.ApplicationPool()
	if err := grant.tokens.Revoke(t.Context(), fixture.session, grant.token); err != nil {
		t.Fatal(err)
	}
	q := mdmcommand.NewPostgresQueue(pool)
	reply, err := q.ReportAndNext(t.Context(), id, mdmcommand.Result{Status: "Idle"})
	if err != nil || reply.Command == nil || reply.Command.UUID == body.CommandUUID {
		t.Fatalf("want a separate system sync on closed enable: %#v %v", reply.Command, err)
	}
	var recorded bool
	if err := pool.QueryRow(t.Context(), `SELECT c.agent_use_id=$2 AND q.closed_reason='requester-ended'
 AND EXISTS (SELECT FROM mdm_commands WHERE command_uuid=$3 AND requested_by_user_id IS NULL AND request_type='DeclarativeManagement')
 FROM mdm_commands c JOIN mdm_enrolment_queue q ON q.command_id=c.id WHERE c.command_uuid=$1`, body.CommandUUID, use, reply.Command.UUID).Scan(&recorded); err != nil || !recorded {
		t.Fatalf("credential and sync: %t %v", recorded, err)
	}
}

func TestIndependentSyncDebtForSameToken(t *testing.T) {
	for _, owed := range []bool{false, true} {
		f, service := prepareOperatorSyncFixture(t, false)
		ctx := t.Context()
		id := f.enrolmentA
		pool := f.harness.ApplicationPool()
		result, err := service.Sync(ctx, f.session, id.String(), "browser-sync-same-token")
		if err != nil {
			t.Fatal(err)
		}
		original := assertSyncResponse(t, f, result, currentSyncToken(t, f))
		if owed {
			seedMissedOperatorSyncEvaluation(ctx, t, f)
			if err := NewPostgresEngine(pool, false).Enable(ctx, id, f.session.UserID); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := f.harness.AdminPool().Exec(ctx, `UPDATE users SET state='disabled',disabled_at=now() WHERE id=$1`, f.session.UserID); err != nil {
			t.Fatal(err)
		}
		reply, err := mdmcommand.NewPostgresQueue(pool).ReportAndNext(ctx, id, mdmcommand.Result{Status: "Idle"})
		if err != nil || (reply.Command != nil) != owed {
			t.Fatalf("owed=%t command=%v err=%v", owed, reply.Command != nil, err)
		}
		if !owed {
			continue
		}
		var system bool
		if err := pool.QueryRow(ctx, `SELECT c.command_uuid=$2 AND c.requested_by_user_id IS NULL AND q.state='in_flight' AND s.declarations_token=$3 AND NOT s.observed
 AND EXISTS (SELECT FROM mdm_enrolment_queue old JOIN mdm_commands personal ON personal.id=old.command_id WHERE personal.command_uuid=$4 AND old.closed_reason='requester-ended')
 FROM mdm_automatic_declarative_syncs s JOIN mdm_enrolment_queue q ON s.queue_id=q.id JOIN mdm_commands c ON c.id=q.command_id WHERE q.enrolment_id=$1`, id, reply.Command.UUID, original.DeclarationsToken, original.CommandUUID).Scan(&system); err != nil || !system {
			t.Fatalf("system duty after closure=%t %v", system, err)
		}
	}
}

func TestOperatorSyncRecordsAdmittedUse(t *testing.T) {
	f, svc := prepareOperatorSyncFixture(t, false)
	ctx, actor, use := newOperatorAgentGrant(t, f).admit(t, "POST /api/v1/mdm/enrolments/{enrolmentId}/declarative-sync")
	actor.AgentGrant.Capability = authz.MDMRemoteOperations
	result, err := svc.Sync(ctx, actor, f.enrolmentA.String(), "delegated-sync-use")
	if err != nil {
		t.Fatal(err)
	}
	response := assertSyncResponse(t, f, result, currentSyncToken(t, f))
	var recorded uuid.UUID
	if err := f.harness.ApplicationPool().QueryRow(ctx, `SELECT agent_use_id FROM mdm_commands WHERE command_uuid=$1`, response.CommandUUID).Scan(&recorded); err != nil || recorded != use {
		t.Fatalf("sync use: %v", err)
	}
}

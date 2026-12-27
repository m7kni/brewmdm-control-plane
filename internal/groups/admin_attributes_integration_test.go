package groups

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/apitoken"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/customattribute"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

func TestAdminAttributeValuesDriveMDMOnlyDeviceRules(t *testing.T) {
	t.Parallel()
	h := startGroupSchema(t)
	ctx := t.Context()
	ownerID := uuid.New()
	f := inventoryFixture{ctx: ctx, t: t, h: h, owner: ownerID.String()}
	f.exec(`WITH person AS (INSERT INTO users(id,state) VALUES ($1,'active') RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,'owner',false FROM person`, ownerID)
	owner := seedAttributeOwnerSession(ctx, t, h, ownerID)
	fleet := newAgentlessFixture(ctx, t, h)
	phone := fleet.device("ios", "iPhone", "iOS").enrolment.String()
	pad := fleet.device("ios", "iPad", "iPadOS").enrolment.String()
	mac := seedGroupEndpoint(ctx, t, h, owner.UserID, "Synthetic Mac")
	attributes := customattribute.NewService(h.ApplicationPool())
	admin := customattribute.Definition{DefinitionID: departmentID, Name: "Rollout ring", ValueType: "string", AdminSet: true}
	agent := customattribute.Definition{DefinitionID: cyclesID, Name: "Battery cycles", ValueType: "integer"}
	if _, err := attributes.Create(ctx, owner, 0, []customattribute.Definition{admin, agent}); err != nil {
		t.Fatalf("publish: %v", err)
	}
	wire, err := attributes.Resolve(ctx, mac)
	if err != nil {
		t.Fatal(err)
	}
	set, err := protocol.DecodeCustomAttributeDefinitionsV1(wire)
	if err != nil || len(set.Definitions) != 1 || set.Definitions[0].DefinitionID != agent.DefinitionID {
		t.Fatalf("agent definitions = %v, %v; want only the agent definition", set.Definitions, err)
	}
	collected := time.Now().UTC().Truncate(time.Second)
	if err := attributes.Report(ctx, mac, attributeReport(t, collected, protocol.CustomAttributeValueV1{DefinitionID: admin.DefinitionID, ValueType: "string", Value: "different"})); !errors.Is(err, customattribute.ErrInvalidInput) {
		t.Fatalf("agent-authored admin fact = %v, want invalid input", err)
	}
	if err := attributes.Report(ctx, mac, attributeReport(t, collected, protocol.CustomAttributeValueV1{DefinitionID: agent.DefinitionID, ValueType: "integer", Value: 7})); err != nil {
		t.Fatal(err)
	}
	change := customattribute.AdminValueChange{SubjectKind: "enrolment", DeviceID: phone, DefinitionID: admin.DefinitionID, Value: json.RawMessage(`"pilot"`)}
	wrongType := change
	wrongType.Value = json.RawMessage(`false`)
	if err := attributes.SetAdminValue(ctx, owner, wrongType); !errors.Is(err, customattribute.ErrInvalidInput) {
		t.Fatalf("invalid typed value = %v", err)
	}
	if err := attributes.SetAdminValue(ctx, owner, change); err != nil {
		t.Fatalf("set MDM-only phone fact: %v", err)
	}
	var authored, reported int
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT
		(SELECT count(*) FROM custom_attribute_admin_values WHERE subject_kind='enrolment' AND subject_id=$1 AND definition_id=$2 AND value='"pilot"'::jsonb),
		(SELECT count(*) FROM custom_attribute_values WHERE definition_id=$2)`, phone, admin.DefinitionID).Scan(&authored, &reported); err != nil || authored != 1 || reported != 0 {
		t.Fatalf("admin value storage: authored=%d reported=%d, err=%v", authored, reported, err)
	}
	_, values, err := attributes.List(ctx, owner)
	if err != nil || len(values) != 1 || values[0].DeviceID != mac || values[0].DefinitionID != agent.DefinitionID || values[0].Value != float64(7) {
		t.Fatalf("list must retain the agent observation and exclude the admin value: %+v (%v)", values, err)
	}
	groups := newGroupService(h)
	preview := func(rule Rule, wantMDM, wantEndpoints []string) {
		t.Helper()
		result, err := groups.Preview(ctx, PreviewInput{UserID: owner.UserID, SessionID: owner.ID, Rule: rule})
		if err != nil || !slices.Equal(sortedStrings(result.AgentlessEnrolmentIDs), sortedStrings(wantMDM)) || !slices.Equal(sortedStrings(result.EndpointIDs), sortedStrings(wantEndpoints)) {
			t.Fatalf("preview = %+v, %v; want MDM %v and endpoints %v", result, err, wantMDM, wantEndpoints)
		}
	}
	pilot := predicateRule(CustomAttributeFactPrefix+admin.DefinitionID, "equals", "pilot")
	preview(pilot, []string{phone}, nil)
	preview(predicateRule(CustomAttributeFactPrefix+agent.DefinitionID, "equals", "7"), nil, []string{mac})

	f.ctx = t.Context()
	scoped := f.customRole(authz.DeviceGroupsRead, authz.DeviceGroupsManage)
	if _, err := groups.Preview(f.ctx, PreviewInput{UserID: scoped.UserID, SessionID: scoped.ID, Rule: pilot}); !errors.Is(err, ErrForbidden) {
		t.Fatalf("preview without custom attribute entitlement = %v, want forbidden", err)
	}
	if _, _, err := attributes.List(f.ctx, scoped); !errors.Is(err, customattribute.ErrForbidden) {
		t.Fatalf("list without custom attribute entitlement = %v, want forbidden", err)
	}
	readOnly := f.customRole(authz.CustomAttributesRead)
	if err := attributes.SetAdminValue(f.ctx, readOnly, change); !errors.Is(err, customattribute.ErrForbidden) {
		t.Fatalf("set with custom attribute read only = %v, want forbidden", err)
	}

	change.Value = json.RawMessage(`null`)
	if err := attributes.SetAdminValue(ctx, owner, change); err != nil {
		t.Fatalf("clear MDM-only phone fact: %v", err)
	}
	preview(pilot, nil, nil)
	preview(predicateRule(CustomAttributeFactPrefix+admin.DefinitionID, "absent", ""), []string{phone, pad}, []string{mac})

	var sets, clears, total int
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT
		count(*) FILTER (WHERE actor_user_id=$1 AND subject_id=$2 AND data=jsonb_build_object('definitionId',$3::text,'subjectKind','enrolment','operation','set','sessionId',$4::text)),
		count(*) FILTER (WHERE actor_user_id=$1 AND subject_id=$2 AND data=jsonb_build_object('definitionId',$3::text,'subjectKind','enrolment','operation','clear','sessionId',$4::text)),
		count(*) FROM audit_events WHERE event_type='custom-attribute.value.changed'`, ownerID, phone, admin.DefinitionID, owner.ID).Scan(&sets, &clears, &total); err != nil || sets != 1 || clears != 1 || total != 2 {
		t.Fatalf("value-free audit set=%d clear=%d total=%d, err=%v", sets, clears, total, err)
	}

	importRows := func(rows ...string) error {
		return attributes.ImportAdminValues(ctx, owner, "subjectKind,deviceId,definitionId,operation,value\n"+strings.Join(rows, "\n"))
	}
	row := func(kind, id, operation, value string) string {
		return strings.Join([]string{kind, id, admin.DefinitionID, operation, value}, ",")
	}
	endpointSet := row("endpoint", mac, "set", `"pilot, ring"`)
	paired := f.correlatedEnrolment(mac).String()
	if err := importRows(row("enrolment", paired, "set", "pilot")); !errors.Is(err, customattribute.ErrInvalidInput) {
		t.Fatalf("import must not silently retarget a paired enrolment to its endpoint, got %v", err)
	}
	if err := importRows(endpointSet, row("enrolment", uuid.NewString(), "set", "pilot")); !errors.Is(err, customattribute.ErrInvalidInput) {
		t.Fatalf("import with a missing enrolment = %v, want invalid input", err)
	}
	preview(predicateRule(CustomAttributeFactPrefix+admin.DefinitionID, "absent", ""), []string{phone, pad}, []string{mac})
	if err := importRows(endpointSet, endpointSet); !errors.Is(err, customattribute.ErrInvalidInput) {
		t.Fatalf("import with duplicate target = %v, want invalid input", err)
	}
	if err := importRows(endpointSet, row("enrolment", phone, "set", "pilot")); err != nil {
		t.Fatalf("import exact endpoint and enrolment values: %v", err)
	}
	preview(pilot, []string{phone}, nil)
	preview(predicateRule(CustomAttributeFactPrefix+admin.DefinitionID, "equals", "pilot, ring"), nil, []string{mac})
	if err := importRows(row("enrolment", phone, "clear", ""), row("endpoint", mac, "clear", "")); err != nil {
		t.Fatalf("clear imported values: %v", err)
	}
	preview(predicateRule(CustomAttributeFactPrefix+admin.DefinitionID, "absent", ""), []string{phone, pad}, []string{mac})
	preview(predicateRule(CustomAttributeFactPrefix+agent.DefinitionID, "equals", "7"), nil, []string{mac})
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT
		count(*) FILTER (WHERE actor_user_id=$1 AND subject_id=$2 AND data=jsonb_build_object('definitionId',$3::text,'subjectKind','endpoint','operation','set','sessionId',$4::text)),
		count(*) FILTER (WHERE actor_user_id=$1 AND subject_id=$2 AND data=jsonb_build_object('definitionId',$3::text,'subjectKind','endpoint','operation','clear','sessionId',$4::text)),
		count(*) FROM audit_events WHERE event_type='custom-attribute.value.changed'`, ownerID, mac, admin.DefinitionID, owner.ID).Scan(&sets, &clears, &total); err != nil || sets != 1 || clears != 1 || total != 6 {
		t.Fatalf("CSV value-free audit for endpoint: set=%d clear=%d total=%d, err=%v", sets, clears, total, err)
	}

	// An agent credential's write names the credential and its use, never a session.
	tokens, err := apitoken.NewService(h.ApplicationPool())
	if err != nil {
		t.Fatal(err)
	}
	minted, err := tokens.Mint(ctx, owner, apitoken.MintInput{Name: "attribute agent", Scopes: []apitoken.Scope{apitoken.AgentOperations}, ExpiresAt: time.Now().Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	admitted, err := tokens.AdmitAgent(ctx, minted.Secret, "PUT /api/v1/custom-attributes/values")
	if err != nil {
		t.Fatal(err)
	}
	agentSession := auth.Session{UserID: admitted.MintedByUserID, AgentGrant: &auth.AgentGrant{TokenID: uuid.MustParse(admitted.TokenID), UseID: admitted.UseID, Capability: authz.CustomAttributesManage}}
	agentCtx := audit.WithAgentUse(auth.WithAdmittedAgent(ctx, agentSession), admitted.UseID)
	change.Value = json.RawMessage(`"agent-set"`)
	if err := attributes.SetAdminValue(agentCtx, agentSession, change); err != nil {
		t.Fatalf("agent set: %v", err)
	}
	var agentEvents, linked int
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT
		count(*) FILTER (WHERE actor_user_id=$1 AND subject_id=$2 AND data=jsonb_build_object('definitionId',$3::text,'subjectKind','enrolment','operation','set','agentCredentialId',$4::text)),
		count(*) FILTER (WHERE data ? 'sessionId')
		FROM audit_events WHERE event_type='custom-attribute.value.changed' AND data ? 'agentCredentialId'`, ownerID, phone, admin.DefinitionID, admitted.TokenID).Scan(&agentEvents, &linked); err != nil || agentEvents != 1 || linked != 0 {
		t.Fatalf("agent audit: matching=%d with session=%d, err=%v", agentEvents, linked, err)
	}
}

// seedAttributeOwnerSession gives the stored Owner a fresh signed-in session, the
// shape the custom attribute publish and value writes require.
func seedAttributeOwnerSession(ctx context.Context, t *testing.T, h *testdb.Harness, userID uuid.UUID) auth.Session {
	t.Helper()
	sessionID := uuid.New()
	pool := h.ApplicationPool()
	token, csrf := sha256.Sum256([]byte("ca-token-"+sessionID.String())), sha256.Sum256([]byte("ca-csrf-"+sessionID.String()))
	if _, err := pool.Exec(ctx, `INSERT INTO sessions(id,user_id,scope,token_digest,csrf_digest,fresh_at,created_at,last_seen_at,idle_expires_at,absolute_expires_at) VALUES($1,$2,'general',$3,$4,clock_timestamp(),clock_timestamp(),clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp()+interval '3 hours')`, sessionID, userID, token[:], csrf[:]); err != nil {
		t.Fatalf("seed session: %v", err)
	}
	testdb.SignIn(ctx, t, pool, sessionID)
	return auth.Session{ID: sessionID.String(), UserID: userID.String(), Scope: authz.GeneralSession}
}

// A compliance check over an admin-authored attribute reads the authored value;
// it has no agent collection time, so the evidence is stamped with the read.
func TestComplianceInventoryReadsAdminAuthoredAttributes(t *testing.T) {
	t.Parallel()
	h := startGroupSchema(t)
	ctx := t.Context()
	ownerID := uuid.New()
	f := inventoryFixture{ctx: ctx, t: t, h: h, owner: ownerID.String()}
	f.exec(`WITH person AS (INSERT INTO users(id,state) VALUES ($1,'active') RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,'owner',false FROM person`, ownerID)
	owner := seedAttributeOwnerSession(ctx, t, h, ownerID)
	mac := seedGroupEndpoint(ctx, t, h, owner.UserID, "Synthetic Mac")
	attributes := customattribute.NewService(h.ApplicationPool())
	admin := customattribute.Definition{DefinitionID: departmentID, Name: "Rollout ring", ValueType: "string", AdminSet: true}
	if _, err := attributes.Create(ctx, owner, 0, []customattribute.Definition{admin}); err != nil {
		t.Fatal(err)
	}
	read := func() ComplianceInventoryResult {
		t.Helper()
		var results map[uuid.UUID]map[string]ComplianceInventoryResult
		subject := ComplianceInventorySubject{Endpoint: uuid.MustParse(mac), Predicates: map[string]Predicate{"inventory-ring": {Fact: CustomAttributeFactPrefix + admin.DefinitionID, Op: "equals", Value: "pilot"}}}
		if err := store.WithTx(ctx, h.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) (err error) {
			results, err = ReadComplianceInventory(ctx, tx, map[uuid.UUID]ComplianceInventorySubject{uuid.New(): subject}, time.Now().UTC(), time.Hour)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		for _, byRule := range results {
			return byRule["inventory-ring"]
		}
		return ComplianceInventoryResult{}
	}
	if got := read(); got.Verdict == VerdictTrue {
		t.Fatalf("unset admin attribute verdict = %q, want not true", got.Verdict)
	}
	change := customattribute.AdminValueChange{SubjectKind: "endpoint", DeviceID: mac, DefinitionID: admin.DefinitionID, Value: json.RawMessage(`"pilot"`)}
	if err := attributes.SetAdminValue(ctx, owner, change); err != nil {
		t.Fatal(err)
	}
	if got := read(); got.Verdict != VerdictTrue || got.ObservedAt.IsZero() {
		t.Fatalf("authored value result = %+v, want a true verdict with a read time", got)
	}
}

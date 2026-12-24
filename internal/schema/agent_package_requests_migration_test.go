package schema_test

import (
	"bytes"
	"errors"
	"fmt"
	"maps"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/m7kni/brewmdm-control-plane/internal/schema/fingerprinttest"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

const agentPackageRequestsStep = "308"

// upgradeToAgentPackageRequests seeds the schema before step 308, applies the step
// and checks that the upgraded catalogue matches a fresh one.
func upgradeToAgentPackageRequests(t *testing.T, seed func(*testdb.Harness)) *testdb.Harness {
	t.Helper()
	current := currentSchemaCached(t)
	before, index := auditSchemaAt(t, current, agentPackageRequestsStep)
	target := auditSchemaAfter(t, current, index)
	ctx := t.Context()
	h := startEmptyParallel(t)
	fingerprinttest.Apply(ctx, t, h, target)
	fresh := fingerprinttest.CatalogFingerprint(ctx, t, h)
	h.Reset(t)
	fingerprinttest.Apply(ctx, t, h, before)
	seed(h)
	fingerprinttest.Apply(ctx, t, h, target)
	assertMigrationState(ctx, t, h, target, index+1)
	if !bytes.Equal(fresh, fingerprinttest.CatalogFingerprint(ctx, t, h)) {
		t.Fatal("fresh and upgraded catalogues differ")
	}
	return h
}

// A request that waits for its script when the server is updated gets the use of the
// agent credential that asked for it, or approved it, and no other. Everything else
// about every request stays, and so do the offers.
func TestAgentPackageRequestsMigrationNamesTheUseOfAWaitingRequest(t *testing.T) {
	const kept = `SELECT jsonb_build_array(
 (SELECT jsonb_agg(to_jsonb(r)-'agent_use_id' ORDER BY id) FROM mdm_package_catalogue_mac_requests r),
 (SELECT jsonb_agg(to_jsonb(o)-'created_by_agent_use_id' ORDER BY id) FROM mdm_self_service_offers o))::text`
	read := func(h *testdb.Harness) (value string) {
		t.Helper()
		if err := h.AdminPool().QueryRow(t.Context(), kept).Scan(&value); err != nil {
			t.Fatal(err)
		}
		return value
	}
	want := map[uuid.UUID]*uuid.UUID{}
	var before string
	h := upgradeToAgentPackageRequests(t, func(h *testdb.Harness) {
		seed := func(statement string, args ...any) {
			t.Helper()
			if err := alone(t, h, statement, args...); err != nil {
				t.Fatal(err)
			}
		}
		use := func(resource uuid.UUID, user any) (id, token uuid.UUID) {
			id, token = uuid.New(), uuid.New()
			seed(`INSERT INTO api_token_audit_events(id,operation,actor_kind,actor_user_id,actor_token_id,subject_token_id,scopes,request_operation,occurred_at) VALUES($1,'use','api-token',$2,$3,$3,ARRAY['agent:operations'],'POST /api/v1/example',now())`, id, user, token)
			seed(`INSERT INTO api_agent_resource_effects(use_event_id,resource_id) VALUES($1,$2)`, id, resource)
			return id, token
		}
		ask := func(kind string, selfService *uuid.UUID, closed bool) uuid.UUID {
			id := uuid.New()
			seed(`INSERT INTO mdm_package_catalogue_mac_requests(id,kind,item_id,revision_id,enrolment_id,authentication_generation,device_id,self_service_request_id,created_at,checked_at,closed_at,closed_reason)
 VALUES($1,$2,gen_random_uuid(),gen_random_uuid(),gen_random_uuid(),gen_random_uuid(),gen_random_uuid(),$3,now(),now(),CASE WHEN $4 THEN now() END,CASE WHEN $4 THEN 'done' END)`, id, kind, selfService, closed)
			want[id] = nil
			return id
		}
		approved := func(request uuid.UUID, key, value string) {
			seed(`INSERT INTO audit_events(id,event_type,actor_user_id,subject_id,occurred_at,data) VALUES(gen_random_uuid(),'mdm.self-service.approved',gen_random_uuid(),$1,now(),
 jsonb_build_object('schemaVersion',1,$2::text,$3::text,'deliveryId',gen_random_uuid()))`, request, key, value)
		}
		for _, kind := range []string{"install", "uninstall"} {
			id := ask(kind, nil, false)
			made, _ := use(id, uuid.New())
			want[id] = &made
			ask(kind, nil, false) // A person's.
		}
		use(ask("install", nil, true), uuid.New()) // Over already.

		byAgent, byPerson, triggered := uuid.New(), uuid.New(), uuid.New()
		id := ask("install", &byAgent, false)
		use(byAgent, uuid.New()) // Another credential's use of the same request.
		made, token := use(byAgent, uuid.New())
		approved(byAgent, "agentCredentialId", token.String())
		want[id] = &made
		ask("install", &byPerson, false)
		use(byPerson, uuid.New())
		approved(byPerson, "sessionId", uuid.NewString())
		ask("install", &triggered, false) // From an offer without approval.
		use(triggered, uuid.New())

		seed(`INSERT INTO mdm_self_service_offers(id,source,item_id,group_id,version_policy,revision_id,approval,created_by_user_id,created_by_session_id,created_at) VALUES
 (gen_random_uuid(),'signed-package',gen_random_uuid(),gen_random_uuid(),'fixed',gen_random_uuid(),'not-required',gen_random_uuid(),gen_random_uuid(),now()),
 (gen_random_uuid(),'signed-package',gen_random_uuid(),gen_random_uuid(),'fixed',gen_random_uuid(),'required',gen_random_uuid(),gen_random_uuid(),now()),
 (gen_random_uuid(),'signed-package',gen_random_uuid(),gen_random_uuid(),'follow-approved',NULL,'required',gen_random_uuid(),NULL,now())`)
		before = read(h)
	})
	if after := read(h); after != before {
		t.Fatalf("the step changed stored rows:\n%s\n%s", before, after)
	}
	rows, err := h.AdminPool().Query(t.Context(), `SELECT id,agent_use_id FROM mdm_package_catalogue_mac_requests`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	found := 0
	for rows.Next() {
		var id uuid.UUID
		var use *uuid.UUID
		if err := rows.Scan(&id, &use); err != nil {
			t.Fatal(err)
		}
		found++
		if expected := want[id]; (use == nil) != (expected == nil) || use != nil && *use != *expected {
			t.Errorf("request %s names use %v, want %v", id, use, expected)
		}
	}
	if err := rows.Err(); err != nil || found != len(want) {
		t.Fatalf("%d requests after the step, want %d (%v)", found, len(want), err)
	}
}

// The step adds one check to audit_events and changes none, so it refuses no event
// that the server writes today. The new names have a closed fact each.
func TestAppStoreAssignmentAuditRefusesNoOtherEvent(t *testing.T) {
	ctx := t.Context()
	const added = "audit_events_mdm_apps_books_assignment_check"
	var checks map[string]string
	h := upgradeToAgentPackageRequests(t, func(h *testdb.Harness) {
		checks = auditChecks(ctx, t, h)
	})
	after := auditChecks(ctx, t, h)
	predicate := after[added]
	if predicate == "" {
		t.Fatal("the step did not add its check")
	}
	delete(after, added)
	if !maps.Equal(checks, after) {
		t.Fatal("the step changed another check on audit_events")
	}
	installAuditVerdict(ctx, t, h, "assignment_verdict", map[string]string{added: predicate})
	if refused := queryAuditStrings(ctx, t, h, `SELECT DISTINCT event_type FROM audit_event_types,
 (VALUES(NULL::uuid),('00000001-0000-4000-8000-000000000001')) AS id(value),(VALUES('{}'::jsonb),('[]'),('null'),('{"unexpected":1}')) AS payload(data)
 WHERE event_type NOT LIKE 'mdm.apps-books.assignment-%' AND assignment_verdict(event_type,id.value,id.value,id.value,payload.data)<>'{}'`); len(refused) != 0 {
		t.Fatalf("the new check refuses %v", refused)
	}

	unit, id := uuid.NewString(), uuid.NewString()
	fact := func(rest string) string {
		return fmt.Sprintf(`{"schemaVersion":1,"unitId":%q,"adamId":"100000001","pricingParam":"STDQ","groupId":%q,"assignmentId":%q%s}`, unit, id, id, rest)
	}
	session, agent := fmt.Sprintf(`,"sessionId":%q`, id), fmt.Sprintf(`,"agentCredentialId":%q`, id)
	const (
		set, withdrawn = "mdm.apps-books.assignment-set", "mdm.apps-books.assignment-withdrawn"
		old, now       = `,"before":{"installMode":"optional"}`, `,"after":{"installMode":"required"}`
	)
	use := fmt.Sprintf(`,"agentUseId":%q`, id)
	for _, test := range []struct {
		label, event, data string
		actor, device      any
		allowed            bool
	}{
		{"assigned by a person", set, fact(session + now), id, nil, true},
		{"changed by an agent", set, fact(agent + use + old + now), id, nil, true},
		{"changed by an agent, with no use", set, fact(agent + old + now), id, nil, true},
		{"withdrawn", withdrawn, fact(session + old), id, nil, true},
		{"no actor", set, fact(session + now), nil, nil, false},
		{"a device", set, fact(session + now), id, id, false},
		{"no session or credential", set, fact(now), id, nil, false},
		{"both", set, fact(session + agent + now), id, nil, false},
		{"a use of no credential", set, fact(session + use + now), id, nil, false},
		{"set without after", set, fact(session + old), id, nil, false},
		{"withdrawn with after", withdrawn, fact(session + old + now), id, nil, false},
		{"withdrawn without before", withdrawn, fact(session), id, nil, false},
		{"another key", set, fact(session + now + `,"name":"x"`), id, nil, false},
		{"another unit", set, fmt.Sprintf(`{"schemaVersion":1,"unitId":%q,"adamId":"100000001","pricingParam":"STDQ","groupId":%q,"assignmentId":%q%s}`, id, id, id, session+now), id, nil, false},
	} {
		err := alone(t, h, `INSERT INTO audit_events(id,event_type,actor_user_id,actor_device_id,subject_id,occurred_at,data) VALUES(gen_random_uuid(),$1,$2,$3,$4,now(),$5::jsonb)`, test.event, test.actor, test.device, unit, test.data)
		if test.allowed {
			if err != nil {
				t.Errorf("%s: %v", test.label, err)
			}
			continue
		}
		var refused *pgconn.PgError
		if !errors.As(err, &refused) || refused.ConstraintName != added {
			t.Errorf("%s: %v, want a refusal by %s", test.label, err, added)
		}
	}
}

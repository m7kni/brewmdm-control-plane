package schema_test

import (
	"errors"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

// Step 308 lets a token rotation and a replacement Apps and Books recovery token
// name an agent credential. Every other rule on both records stays, and so do the
// rows stored before it.
func TestAgentTokenRotationAndRecoveryMigration(t *testing.T) {
	const (
		rotation = "api_token_audit_events_operation_check"
		recovery = "mdm_apps_books_registration_recovered_candidate"

		event = `INSERT INTO api_token_audit_events(id,operation,actor_kind,actor_user_id,actor_token_id,actor_scim_credential_id,subject_token_id,scopes,occurred_at) VALUES(gen_random_uuid(),`
		// Then: browser session, agent use, operation, generation and candidate digest.
		dispatch = `INSERT INTO mdm_apps_books_registration_dispatches(id,unit_id,actor_user_id,admitted_at,browser_session_id,agent_use_id,operation,candidate_generation,recovered_candidate_sha256) VALUES(gen_random_uuid(),gen_random_uuid(),gen_random_uuid(),now(),`

		personRotates = event + `'rotate','browser-user',gen_random_uuid(),NULL,NULL,gen_random_uuid(),ARRAY['fleet-config:plan'],now())`
		agentRotates  = event + `'rotate','api-token',NULL,gen_random_uuid(),NULL,gen_random_uuid(),ARRAY['fleet-config:plan'],now())`
		personRecover = dispatch + `gen_random_uuid(),NULL,'verify',1,sha256('candidate'))`
		agentRecover  = dispatch + `NULL,gen_random_uuid(),'verify',1,sha256('candidate'))`

		kept = `SELECT jsonb_build_array(
 (SELECT jsonb_agg(to_jsonb(e) ORDER BY id) FROM api_token_audit_events e),
 (SELECT jsonb_agg(to_jsonb(d) ORDER BY id) FROM mdm_apps_books_registration_dispatches d))::text`
	)
	read := func(h *testdb.Harness) (rows string) {
		t.Helper()
		if err := h.AdminPool().QueryRow(t.Context(), kept).Scan(&rows); err != nil {
			t.Fatal(err)
		}
		return rows
	}
	accepted := func(h *testdb.Harness, label, statement string) {
		t.Helper()
		if err := alone(t, h, statement); err != nil {
			t.Errorf("%s: %v", label, err)
		}
	}
	// An empty constraint takes a refusal by any CHECK.
	refused := func(h *testdb.Harness, label, statement, constraint string) {
		t.Helper()
		var check *pgconn.PgError
		if err := alone(t, h, statement); !errors.As(err, &check) || check.Code != "23514" || constraint != "" && check.ConstraintName != constraint {
			t.Errorf("%s: %v, want a refusal by %q", label, err, constraint)
		}
	}

	var before string
	h := upgradeToAgentPackageRequests(t, func(h *testdb.Harness) {
		accepted(h, "a person's rotation before the step", personRotates)
		accepted(h, "a person's recovery before the step", personRecover)
		accepted(h, "an agent's claim before the step", dispatch+`NULL,gen_random_uuid(),'claim',0,NULL)`)
		refused(h, "an agent's rotation before the step", agentRotates, rotation)
		refused(h, "an agent's recovery before the step", agentRecover, recovery)
		before = read(h)
	})
	if after := read(h); after != before {
		t.Fatalf("the step changed stored rows:\n%s\n%s", before, after)
	}
	accepted(h, "a person's rotation", personRotates)
	accepted(h, "an agent's rotation", agentRotates)
	accepted(h, "a person's recovery", personRecover)
	accepted(h, "an agent's recovery", agentRecover)

	refused(h, "a SCIM credential's rotation", event+`'rotate','scim-credential',NULL,NULL,gen_random_uuid(),gen_random_uuid(),ARRAY['fleet-config:plan'],now())`, "")
	refused(h, "an unknown operation", event+`'renew','api-token',NULL,gen_random_uuid(),NULL,gen_random_uuid(),ARRAY['fleet-config:plan'],now())`, rotation)
	refused(h, "a recovery without a generation", dispatch+`NULL,gen_random_uuid(),'verify',0,sha256('candidate'))`, recovery)
	refused(h, "a recovery that claims", dispatch+`NULL,gen_random_uuid(),'claim',1,sha256('candidate'))`, recovery)
	refused(h, "a recovery with a short digest", dispatch+`NULL,gen_random_uuid(),'verify',1,'\x01')`, recovery)
	refused(h, "a recovery that names nobody", dispatch+`NULL,NULL,'verify',1,sha256('candidate'))`, "")
	refused(h, "a recovery that names both", dispatch+`gen_random_uuid(),gen_random_uuid(),'verify',1,sha256('candidate'))`, "")
}

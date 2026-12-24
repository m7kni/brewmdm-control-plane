package softwareupdate_test

import (
	"encoding/json"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

type latestFact struct {
	scope    string
	revision int64
	outcome  string
}

func latestFactData(t *testing.T, fact latestFact, sessionID string) string {
	t.Helper()
	data := map[string]any{"schemaVersion": 1, "scope": fact.scope, "resolutionRevision": fact.revision, "outcome": fact.outcome}
	if sessionID != "" {
		data["sessionId"] = sessionID
	}
	body, err := json.Marshal(data)
	if err != nil {
		t.Fatal(err)
	}
	return string(body)
}

func assertLatestBrowserFacts(t *testing.T, h *testdb.Harness, owner auth.Session, expected ...latestFact) {
	t.Helper()
	var all int
	if err := h.AdminPool().QueryRow(t.Context(), `SELECT count(*) FROM audit_events WHERE event_type=$1 AND actor_user_id=$2 AND data->>'sessionId'=$3`, latestResolutionEvent, owner.UserID, owner.ID).Scan(&all); err != nil {
		t.Fatal(err)
	}
	if all != len(expected) {
		t.Fatalf("browser has %d committed facts, want %d", all, len(expected))
	}
	for _, fact := range expected {
		var n int
		if err := h.AdminPool().QueryRow(t.Context(), `SELECT count(*) FROM audit_events a
LEFT JOIN api_agent_domain_events l ON l.event_id=a.id
WHERE a.event_type=$1 AND a.actor_user_id=$2 AND a.subject_id IS NULL AND a.actor_device_id IS NULL AND a.data=$3::jsonb AND l.event_id IS NULL`, latestResolutionEvent, owner.UserID, latestFactData(t, fact, owner.ID)).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n != 1 {
			t.Fatalf("missing or duplicated exact browser fact for %s at revision %d", fact.scope, fact.revision)
		}
	}
}

func newLatestUseSet() map[uuid.UUID]struct{} { return make(map[uuid.UUID]struct{}) }

// Exactly one new use is expected after a request with valid bearer admission.
// Identify it by exclusion, not by guessing which timestamp is newest.
func nextLatestUse(t *testing.T, h *testdb.Harness, owner auth.Session, tokenID string, seen map[uuid.UUID]struct{}) uuid.UUID {
	t.Helper()
	rows, err := h.AdminPool().Query(t.Context(), `SELECT id FROM api_token_audit_events
WHERE operation='use' AND actor_user_id=$1 AND actor_token_id=$2 AND subject_token_id=$2 AND request_operation=$3`, owner.UserID, tokenID, latestResolutionOp)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var next uuid.UUID
	for rows.Next() {
		var id uuid.UUID
		if err := rows.Scan(&id); err != nil {
			t.Fatal(err)
		}
		if _, known := seen[id]; !known {
			if next != uuid.Nil {
				t.Fatal("request recorded more than one new use")
			}
			next = id
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if next == uuid.Nil {
		t.Fatal("missing exact Owner, token and route use row")
	}
	seen[next] = struct{}{}
	return next
}

func assertLatestAgentFacts(t *testing.T, h *testdb.Harness, owner auth.Session, use uuid.UUID, expected ...latestFact) {
	t.Helper()
	var all int
	var resource bool
	if err := h.AdminPool().QueryRow(t.Context(), `SELECT
 (SELECT count(*) FROM api_agent_domain_events l JOIN audit_events a ON a.id=l.event_id WHERE l.use_event_id=$1 AND a.event_type=$2),
 EXISTS (SELECT 1 FROM api_agent_resource_effects WHERE use_event_id=$1)`, use, latestResolutionEvent).Scan(&all, &resource); err != nil {
		t.Fatal(err)
	}
	if all != len(expected) || resource {
		t.Fatalf("use has %d resolution facts, want %d, and resource=%t (want false)", all, len(expected), resource)
	}
	for _, fact := range expected {
		var n int
		if err := h.AdminPool().QueryRow(t.Context(), `SELECT count(*) FROM api_agent_domain_events l JOIN audit_events a ON a.id=l.event_id
WHERE l.use_event_id=$1 AND a.event_type=$2 AND a.actor_user_id=$3 AND a.subject_id IS NULL AND a.actor_device_id IS NULL AND a.data=$4::jsonb`, use, latestResolutionEvent, owner.UserID, latestFactData(t, fact, "")).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n != 1 {
			t.Fatalf("missing or duplicated exact bearer fact for %s at revision %d", fact.scope, fact.revision)
		}
	}
}

func assertLatestResolutionRevision(t *testing.T, h *testdb.Harness, scope string, expected int64) {
	t.Helper()
	var revision int64
	if err := h.AdminPool().QueryRow(t.Context(), `SELECT resolution_revision FROM mdm_update_latest_intents WHERE role=$1`, scope).Scan(&revision); err != nil {
		t.Fatal(err)
	}
	if revision != expected {
		t.Fatalf("%s resolution revision %d, want %d", scope, revision, expected)
	}
}

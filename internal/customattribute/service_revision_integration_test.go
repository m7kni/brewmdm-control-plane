package customattribute

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"

	"github.com/google/uuid"
	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

func startRevisionHarness(t *testing.T) (*testdb.Harness, *Service, auth.Session) {
	t.Helper()
	source, err := dbschema.Source()
	if err != nil {
		t.Fatalf("load schema: %v", err)
	}
	harness := testdb.StartWithSchema(t, source)
	ctx := context.Background()
	userID, sessionID := uuid.New(), uuid.New()
	pool := harness.ApplicationPool()
	if _, err := pool.Exec(ctx, `WITH person AS (INSERT INTO users(id,state,created_at) VALUES ($1,'active',clock_timestamp()) RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,'owner',false FROM person`, userID); err != nil {
		t.Fatalf("seed owner: %v", err)
	}
	token, csrf := sha256.Sum256([]byte("ca-token-"+sessionID.String())), sha256.Sum256([]byte("ca-csrf-"+sessionID.String()))
	if _, err := pool.Exec(ctx, `INSERT INTO sessions(id,user_id,scope,token_digest,csrf_digest,fresh_at,created_at,last_seen_at,idle_expires_at,absolute_expires_at) VALUES($1,$2,'general',$3,$4,clock_timestamp(),clock_timestamp(),clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp()+interval '3 hours')`, sessionID, userID, token[:], csrf[:]); err != nil {
		t.Fatalf("seed session: %v", err)
	}
	testdb.SignIn(ctx, t, pool, sessionID)
	return harness, NewService(pool), auth.Session{ID: sessionID.String(), UserID: userID.String(), Scope: authz.GeneralSession}
}

func definition(name string) Definition {
	return Definition{DefinitionID: uuid.NewString(), Name: name, ValueType: "string"}
}

func definitionNames(set Definitions) []string {
	names := make([]string, len(set.Definitions))
	for i, item := range set.Definitions {
		names[i] = item.Name
	}
	return names
}

func requireNames(t *testing.T, label string, got Definitions, want ...string) {
	t.Helper()
	names := definitionNames(got)
	if len(names) != len(want) {
		t.Fatalf("%s = %v, want %v", label, names, want)
	}
	for i := range want {
		if names[i] != want[i] {
			t.Fatalf("%s = %v, want %v", label, names, want)
		}
	}
}

func setCount(ctx context.Context, t *testing.T, harness *testdb.Harness) (sets int, revision int64) {
	t.Helper()
	pool := harness.ApplicationPool()
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM custom_attribute_definition_sets`).Scan(&sets); err != nil {
		t.Fatalf("count sets: %v", err)
	}
	if err := pool.QueryRow(ctx, `SELECT current_revision FROM custom_attribute_state WHERE singleton`).Scan(&revision); err != nil {
		t.Fatalf("read revision: %v", err)
	}
	return sets, revision
}

func TestPublishDefinitionSetCommitsValueFreeAudit(t *testing.T) {
	t.Parallel()
	harness, service, session := startRevisionHarness(t)
	ctx := context.Background()
	published, err := service.Create(ctx, session, 0, []Definition{definition("Synthetic attribute")})
	if err != nil {
		t.Fatalf("publish definitions: %v", err)
	}
	if published.Revision != 1 {
		t.Fatalf("published revision = %d, want 1", published.Revision)
	}

	var matching, total int
	if err := harness.ApplicationPool().QueryRow(ctx, `
SELECT count(*) FILTER (WHERE audit.actor_user_id=$1 AND audit.actor_device_id IS NULL
    AND audit.data='{}'::jsonb AND audit.occurred_at=definition_set.created_at
    AND EXISTS (SELECT 1 FROM outbox_events WHERE topic='audit.event-recorded' AND payload->>'auditEventId'=audit.id::text)),
    count(*)
FROM audit_events audit
LEFT JOIN custom_attribute_definition_sets definition_set ON definition_set.id=audit.subject_id AND definition_set.revision=1
WHERE audit.event_type='custom-attribute.definitions.published'`, session.UserID).Scan(&matching, &total); err != nil {
		t.Fatalf("read publication audit: %v", err)
	}
	if matching != 1 || total != 1 {
		t.Fatalf("publication audit rows matching=%d total=%d, want exactly one value-free fact with an outbox event", matching, total)
	}
}

func TestPublishDefinitionSetRollsBackWhenAuditIsUnavailable(t *testing.T) {
	t.Parallel()
	harness, service, session := startRevisionHarness(t)
	ctx := context.Background()
	// Removing only the audit insert grant leaves the normal publication writes
	// available, so a missing or best-effort append cannot pass this check.
	if _, err := harness.MigrationPool().Exec(ctx, `REVOKE INSERT ON audit_events FROM brewmdm_app`); err != nil {
		t.Fatalf("withhold audit insert: %v", err)
	}
	published, err := service.Create(ctx, session, 0, []Definition{definition("Synthetic attribute")})
	if !errors.Is(err, ErrUnavailable) || published.Revision != 0 || len(published.Definitions) != 0 {
		t.Fatalf("publish with audit unavailable: revision=%d definitions=%d err=%v, want empty result and ErrUnavailable", published.Revision, len(published.Definitions), err)
	}
	if sets, revision := setCount(ctx, t, harness); sets != 0 || revision != 0 {
		t.Fatalf("failed publication left %d sets at revision %d, want no committed change", sets, revision)
	}
	var audits, outbox int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT (SELECT count(*) FROM audit_events), (SELECT count(*) FROM outbox_events)`).Scan(&audits, &outbox); err != nil {
		t.Fatalf("read rolled-back audit effects: %v", err)
	}
	if audits != 0 || outbox != 0 {
		t.Fatalf("failed publication left %d audit and %d outbox rows, want none", audits, outbox)
	}
}

// A publish that was delayed in transit lands after a newer publish built from
// the same revision. It must be refused, and the newer set must survive.
func TestDelayedPublishCannotReplaceANewerSet(t *testing.T) {
	t.Parallel()
	harness, service, session := startRevisionHarness(t)
	ctx := context.Background()

	existing := definition("Existing")
	first, err := service.Create(ctx, session, 0, []Definition{existing})
	if err != nil {
		t.Fatalf("first publish: %v", err)
	}
	if first.Revision != 1 {
		t.Fatalf("first revision = %d, want 1", first.Revision)
	}

	// Two operators read revision 1. The first publishes and commits.
	delayed := []Definition{existing, definition("Delayed")}
	newer := []Definition{existing, definition("Newer")}
	committed, err := service.Create(ctx, session, 1, newer)
	if err != nil {
		t.Fatalf("newer publish: %v", err)
	}
	if committed.Revision != 2 {
		t.Fatalf("newer revision = %d, want 2", committed.Revision)
	}

	// The delayed publish, built from revision 1, now arrives.
	refused, err := service.Create(ctx, session, 1, delayed)
	if !errors.Is(err, ErrRevisionConflict) {
		t.Fatalf("delayed publish error = %v, want ErrRevisionConflict", err)
	}
	if refused.Revision != 0 || len(refused.Definitions) != 0 {
		t.Fatalf("refused publish returned a set: %#v", refused)
	}

	current, _, err := service.List(ctx, session)
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if current.Revision != 2 {
		t.Fatalf("current revision = %d, want 2", current.Revision)
	}
	requireNames(t, "current set", current, "Existing", "Newer")
	raw, err := service.Resolve(ctx, uuid.NewString())
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}
	served, err := protocol.DecodeCustomAttributeDefinitionsV1(raw)
	if err != nil || served.Revision != 2 || len(served.Definitions) != 2 || served.Definitions[1].Name != "Newer" {
		t.Fatalf("agents are served %+v (err %v), want the newer revision 2 set", served, err)
	}
	if sets, revision := setCount(ctx, t, harness); sets != 2 || revision != 2 {
		t.Fatalf("refused publish wrote state: %d sets, revision %d; want 2 sets, revision 2", sets, revision)
	}
}

func TestPublishRefusesARevisionAheadOfTheCurrentOne(t *testing.T) {
	t.Parallel()
	harness, service, session := startRevisionHarness(t)
	ctx := context.Background()
	if _, err := service.Create(ctx, session, 5, []Definition{definition("Ahead")}); !errors.Is(err, ErrRevisionConflict) {
		t.Fatalf("publish ahead of current error = %v, want ErrRevisionConflict", err)
	}
	if sets, revision := setCount(ctx, t, harness); sets != 0 || revision != 0 {
		t.Fatalf("refused publish wrote state: %d sets, revision %d", sets, revision)
	}
}

func TestPublishAcceptsTheCurrentRevisionAndAdvancesIt(t *testing.T) {
	t.Parallel()
	_, service, session := startRevisionHarness(t)
	ctx := context.Background()
	var previous uint64
	for _, name := range []string{"One", "Two", "Three"} {
		got, err := service.Create(ctx, session, previous, []Definition{definition(name)})
		if err != nil {
			t.Fatalf("publish %s at revision %d: %v", name, previous, err)
		}
		if got.Revision != previous+1 {
			t.Fatalf("publish %s revision = %d, want %d", name, got.Revision, previous+1)
		}
		previous = got.Revision
	}
}

// Publishes racing from one revision: exactly one commits, the rest conflict.
func TestConcurrentPublishesFromOneRevisionCommitExactlyOne(t *testing.T) {
	t.Parallel()
	harness, service, session := startRevisionHarness(t)
	ctx := context.Background()
	if _, err := service.Create(ctx, session, 0, []Definition{definition("Base")}); err != nil {
		t.Fatalf("base publish: %v", err)
	}
	const racers = 6
	results := make([]error, racers)
	var start, done sync.WaitGroup
	start.Add(1)
	for i := 0; i < racers; i++ {
		done.Add(1)
		go func(i int) {
			defer done.Done()
			start.Wait()
			_, results[i] = service.Create(ctx, session, 1, []Definition{definition("Racer")})
		}(i)
	}
	start.Done()
	done.Wait()
	committed, conflicts := 0, 0
	for _, err := range results {
		switch {
		case err == nil:
			committed++
		case errors.Is(err, ErrRevisionConflict):
			conflicts++
		default:
			t.Fatalf("unexpected publish error: %v", err)
		}
	}
	if committed != 1 || conflicts != racers-1 {
		t.Fatalf("committed %d, conflicts %d; want 1 and %d", committed, conflicts, racers-1)
	}
	if sets, revision := setCount(ctx, t, harness); sets != 2 || revision != 2 {
		t.Fatalf("state after race: %d sets, revision %d; want 2 and 2", sets, revision)
	}
}

func TestAccessGroupAdminValues(t *testing.T) {
	ctx := t.Context()
	h, s, owner := startRevisionHarness(t)
	actor := seedSession(ctx, t, h, "operator")
	device := seedDevice(ctx, t, h, owner)
	f := definition("Cost")
	f.AdminSet = true
	if _, err := s.Create(ctx, owner, 0, []Definition{f}); err != nil {
		t.Fatal(err)
	}
	testdb.AssignCustomRole(t, h, owner.UserID, actor.UserID, "fleet.read", "custom-attributes.read", "custom-attributes.manage")
	group := testdb.DeviceAccessGroup(t, h, owner.UserID, actor.UserID, device)
	testdb.SetAccessRule(t, h, owner.UserID, group, `{"predicate":{"fact":"custom_attribute.`+f.DefinitionID+`","op":"equals","value":"Office"}}`)
	change := AdminValueChange{SubjectKind: "endpoint", DeviceID: device, DefinitionID: f.DefinitionID, Value: []byte(`"Office"`)}
	if err := s.SetAdminValue(ctx, actor, change); !errors.Is(err, ErrForbidden) {
		t.Errorf("set = %v, want forbidden", err)
	}
	if err := s.ImportAdminValues(ctx, actor, "subjectKind,deviceId,definitionId,operation,value\nendpoint,"+device+","+f.DefinitionID+",set,Elsewhere\n"); !errors.Is(err, ErrForbidden) {
		t.Errorf("import = %v, want forbidden", err)
	}
	if err := s.SetAdminValue(ctx, owner, change); err != nil {
		t.Fatal(err)
	}
}

func TestAccessGroupDefinitionAndValueLease(t *testing.T) {
	ctx := t.Context()
	h, s, owner := startRevisionHarness(t)
	actor := seedSession(ctx, t, h, "operator")
	device := seedDevice(ctx, t, h, owner)
	f := definition("Cost")
	f.AdminSet = true
	if _, err := s.Create(ctx, owner, 0, []Definition{f}); err != nil {
		t.Fatal(err)
	}
	testdb.AssignCustomRole(t, h, owner.UserID, actor.UserID, "fleet.read", "custom-attributes.read", "custom-attributes.manage")
	group := testdb.DeviceAccessGroup(t, h, owner.UserID, actor.UserID, device)
	testdb.SetAccessRule(t, h, owner.UserID, group, `{"predicate":{"fact":"custom_attribute.`+f.DefinitionID+`","op":"equals","value":"Office"}}`)
	defs, _, err := s.List(ctx, actor)
	if err != nil || len(defs.Definitions) != 1 {
		t.Fatalf("list: %v", err)
	}
	raw, err := json.Marshal(defs)
	if err != nil || !strings.Contains(string(raw), `"readOnly":true`) {
		t.Errorf("missing read-only definition: %s", raw)
	}
	change := AdminValueChange{SubjectKind: "endpoint", DeviceID: device, DefinitionID: f.DefinitionID, Value: []byte(`"Office"`)}
	if err := testdb.BehindGroupWriter(t, h, nil, func(ctx context.Context) error { return s.SetAdminValue(ctx, actor, change) }); !errors.Is(err, ErrForbidden) {
		t.Fatal(err)
	}
	changed := f
	changed.AdminSet = false
	if err := testdb.BehindGroupWriter(t, h, nil, func(ctx context.Context) error {
		_, err := s.Create(ctx, actor, 1, []Definition{changed})
		return err
	}); !errors.Is(err, ErrForbidden) {
		t.Errorf("change source: %v", err)
	}
	if _, err := s.Create(ctx, actor, 1, []Definition{definition("Other")}); !errors.Is(err, ErrForbidden) {
		t.Errorf("remove: %v", err)
	}
	if _, err := s.Create(ctx, actor, 1, []Definition{f, definition("Other")}); err != nil {
		t.Errorf("unrelated: %v", err)
	}
}

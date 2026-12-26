package customattribute

import (
	"context"
	"crypto/sha256"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func scripted(name, valueType, body string) Definition {
	return Definition{DefinitionID: uuid.NewString(), Name: name, ValueType: valueType, Script: &Script{RunAs: "root", Interpreter: "bash", Body: body}}
}

func seedDevice(ctx context.Context, t *testing.T, harness *testdb.Harness, owner auth.Session) string {
	t.Helper()
	device := uuid.NewString()
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO managed_endpoints (id, name, endpoint_update_variant, status, enrollment_approving_owner_user_id, authority_version, created_at, platform, homebrew_prefix)
		VALUES ($1, 'Synthetic Mac', 'test', 'active', $2, 1, clock_timestamp(), 'macos', '/opt/homebrew')`, device, owner.UserID); err != nil {
		t.Fatalf("seed device: %v", err)
	}
	return device
}

type storedValue struct {
	value       string
	source      string
	stale       bool
	revision    int64
	lastError   string
	collectedAt time.Time
}

func readStored(ctx context.Context, t *testing.T, harness *testdb.Harness, device, definition string) storedValue {
	t.Helper()
	var s storedValue
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT value::text,source,stale,COALESCE(script_revision,0),COALESCE(last_error,''),collected_at FROM custom_attribute_values WHERE device_id=$1 AND definition_id=$2`, device, definition).Scan(&s.value, &s.source, &s.stale, &s.revision, &s.lastError, &s.collectedAt); err != nil {
		t.Fatalf("read stored value: %v", err)
	}
	return s
}

func seedSession(ctx context.Context, t *testing.T, harness *testdb.Harness, role string) auth.Session {
	t.Helper()
	userID, sessionID := uuid.New(), uuid.New()
	pool := harness.ApplicationPool()
	if _, err := pool.Exec(ctx, `WITH person AS (INSERT INTO users(id,state,created_at) VALUES ($1,'active',clock_timestamp()) RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,$2,false FROM person`, userID, role); err != nil {
		t.Fatalf("seed %s: %v", role, err)
	}
	token, csrf := sha256.Sum256([]byte("token-"+sessionID.String())), sha256.Sum256([]byte("csrf-"+sessionID.String()))
	if _, err := pool.Exec(ctx, `INSERT INTO sessions(id,user_id,scope,token_digest,csrf_digest,fresh_at,created_at,last_seen_at,idle_expires_at,absolute_expires_at) VALUES($1,$2,'general',$3,$4,clock_timestamp(),clock_timestamp(),clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp()+interval '3 hours')`, sessionID, userID, token[:], csrf[:]); err != nil {
		t.Fatalf("seed session: %v", err)
	}
	testdb.SignIn(ctx, t, pool, sessionID)
	return auth.Session{ID: sessionID.String(), UserID: userID.String(), Scope: authz.GeneralSession}
}

func TestScriptRevisionsAreImmutableAndAudited(t *testing.T) {
	t.Parallel()
	harness, service, owner := startRevisionHarness(t)
	ctx := context.Background()
	definition := scripted("Battery cycles", "integer", "ioreg | grep CycleCount")
	first, err := service.Create(ctx, owner, 0, []Definition{definition})
	if err != nil {
		t.Fatalf("publish with a script: %v", err)
	}
	if got := first.Definitions[0].Script; got == nil || got.Revision != 1 || got.IntervalSeconds != 86400 {
		t.Fatalf("published script = %+v, want revision 1 with the default interval", got)
	}
	// The same script again is not a new revision.
	if _, err := service.Create(ctx, owner, 1, []Definition{definition}); err != nil {
		t.Fatal(err)
	}
	// A change is the next revision; the old one stays as it was.
	changed := definition
	changed.Script = &Script{RunAs: "root", Interpreter: "zsh", Body: "echo 7", IntervalSeconds: 3600}
	second, err := service.Create(ctx, owner, 2, []Definition{changed})
	if err != nil {
		t.Fatal(err)
	}
	if got := second.Definitions[0].Script; got.Revision != 2 || got.Interpreter != "zsh" {
		t.Fatalf("changed script = %+v, want revision 2", got)
	}
	// Removing the definition retires the script with a body-less revision.
	if _, err := service.Create(ctx, owner, 3, nil); err != nil {
		t.Fatal(err)
	}
	var revisions, retired, scriptIDs, audited int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*),count(*) FILTER (WHERE body IS NULL),count(DISTINCT script_id),
		(SELECT count(*) FROM audit_events WHERE event_type='custom-attribute.definitions.published' AND data='{}'::jsonb)
		FROM custom_attribute_scripts WHERE definition_id=$1`, definition.DefinitionID).Scan(&revisions, &retired, &scriptIDs, &audited); err != nil {
		t.Fatal(err)
	}
	if revisions != 3 || retired != 1 || scriptIDs != 1 || audited != 4 {
		t.Fatalf("revisions=%d retired=%d scriptIDs=%d audited=%d, want 3, 1, 1 and 4 value-free publication events", revisions, retired, scriptIDs, audited)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE custom_attribute_scripts SET body='x'`); err == nil {
		t.Fatal("an application update of a script revision succeeded")
	}
}

func TestOwnersAndAdminsPublishScriptsAndOperatorsDoNot(t *testing.T) {
	t.Parallel()
	harness, service, owner := startRevisionHarness(t)
	ctx := context.Background()
	admin := seedSession(ctx, t, harness, "admin")
	if _, err := service.Create(ctx, admin, 0, []Definition{definition("Plain")}); err != nil {
		t.Fatalf("an admin publishing a definition without a script: %v", err)
	}
	operator := seedSession(ctx, t, harness, "operator")
	if _, err := service.Create(ctx, operator, 1, []Definition{scripted("Scripted", "string", "echo hi")}); !errors.Is(err, ErrForbidden) {
		t.Fatalf("an operator publishing a script = %v, want ErrForbidden", err)
	}
	if _, err := service.Create(ctx, admin, 1, []Definition{scripted("Scripted", "string", "echo hi")}); err != nil {
		t.Fatalf("an admin publishing a script: %v", err)
	}
	if _, err := service.Create(ctx, owner, 2, []Definition{scripted("Scripted", "string", "echo hi")}); err != nil {
		t.Fatalf("an owner publishing a script: %v", err)
	}
}

func TestAFailedRunKeepsTheLastGoodValueMarkedStale(t *testing.T) {
	t.Parallel()
	harness, service, owner := startRevisionHarness(t)
	ctx := context.Background()
	definition := scripted("Battery cycles", "integer", "echo 7")
	if _, err := service.Create(ctx, owner, 0, []Definition{definition}); err != nil {
		t.Fatal(err)
	}
	device := seedDevice(ctx, t, harness, owner)
	id := definition.DefinitionID
	base := time.Now().UTC().Add(-time.Hour).Truncate(time.Second)
	run := func(minute int, failure string, value any) error {
		return service.ApplyScriptResult(ctx, device, ScriptResult{DefinitionID: id, ScriptRevision: 1, ValueType: "integer", Value: value, StartedAt: base.Add(time.Duration(minute) * time.Minute), Failure: failure})
	}

	// A first failure with no value yet is recorded, with nothing to read.
	if err := run(1, "timed-out", nil); err != nil {
		t.Fatal(err)
	}
	if got := readStored(ctx, t, harness, device, id); got.value != "null" || !got.stale || got.lastError != "timed-out" || got.source != "script" {
		t.Fatalf("first failed run = %+v", got)
	}
	if err := run(2, "", float64(7)); err != nil {
		t.Fatal(err)
	}
	good := readStored(ctx, t, harness, device, id)
	if good.value != "7" || good.stale || good.lastError != "" || good.revision != 1 || !good.collectedAt.Equal(base.Add(2*time.Minute)) {
		t.Fatalf("good run = %+v", good)
	}
	// The next run fails: the value stays, marked stale, with the reason.
	if err := run(3, "exited-nonzero", nil); err != nil {
		t.Fatal(err)
	}
	if got := readStored(ctx, t, harness, device, id); got.value != "7" || !got.stale || got.lastError != "exited-nonzero" || !got.collectedAt.Equal(good.collectedAt) {
		t.Fatalf("failed run = %+v, want value 7 kept, stale, collected at the good run", got)
	}
	// A late result changes nothing.
	if err := run(1, "", float64(99)); err != nil {
		t.Fatal(err)
	}
	if got := readStored(ctx, t, harness, device, id); got.value != "7" || !got.stale {
		t.Fatalf("late result changed the value: %+v", got)
	}
	// A good run clears the mark and the reason.
	if err := run(4, "", float64(8)); err != nil {
		t.Fatal(err)
	}
	if got := readStored(ctx, t, harness, device, id); got.value != "8" || got.stale || got.lastError != "" {
		t.Fatalf("recovered run = %+v", got)
	}
	// The listing shows the same facts.
	_, values, err := service.List(ctx, owner)
	if err != nil || len(values) != 1 || values[0].Source != "script" || values[0].Stale || values[0].ScriptRevision != 1 || values[0].LastAttemptAt == nil {
		t.Fatalf("listed values = %+v, err = %v", values, err)
	}
}

func TestResultsAreBoundToTheCurrentRevisionAndType(t *testing.T) {
	t.Parallel()
	harness, service, owner := startRevisionHarness(t)
	ctx := context.Background()
	definition := scripted("Department", "string", "echo Engineering")
	if _, err := service.Create(ctx, owner, 0, []Definition{definition}); err != nil {
		t.Fatal(err)
	}
	device := seedDevice(ctx, t, harness, owner)
	apply := func(revision uint64, valueType string, value any) error {
		return service.ApplyScriptResult(ctx, device, ScriptResult{DefinitionID: definition.DefinitionID, ScriptRevision: revision, ValueType: valueType, Value: value, StartedAt: time.Now().UTC().Add(-time.Minute)})
	}
	if err := apply(1, "string", "Engineering"); err != nil {
		t.Fatal(err)
	}
	// The script changes: the stored value no longer describes it, and a late
	// result for the old revision is refused rather than relabelled.
	changed := definition
	changed.Script = &Script{RunAs: "root", Interpreter: "bash", Body: "echo Sales"}
	if _, err := service.Create(ctx, owner, 1, []Definition{changed}); err != nil {
		t.Fatal(err)
	}
	if got := readStored(ctx, t, harness, device, definition.DefinitionID); !got.stale || got.value != `"Engineering"` {
		t.Fatalf("after a script change = %+v, want the value kept and stale", got)
	}
	if err := apply(1, "string", "Engineering"); !errors.Is(err, ErrSupersededScript) {
		t.Fatalf("result for the old revision = %v, want ErrSupersededScript", err)
	}
	if err := apply(2, "integer", float64(1)); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("result of the wrong type = %v, want ErrInvalidInput", err)
	}
	if err := apply(2, "string", "Sales"); err != nil {
		t.Fatal(err)
	}
	if got := readStored(ctx, t, harness, device, definition.DefinitionID); got.stale || got.value != `"Sales"` || got.revision != 2 {
		t.Fatalf("after the new revision's run = %+v", got)
	}
}

// Nothing signs a script that nobody has chosen a user for, so no Mac renews
// its value. A late result is kept, and never reads as current.
func TestAScriptWithoutAUserGivesNoCurrentValue(t *testing.T) {
	t.Parallel()
	harness, service, owner := startRevisionHarness(t)
	ctx := t.Context()
	definition := scripted("Department", "string", "echo Engineering")
	chosen := *definition.Script
	definition.Script = &Script{Interpreter: chosen.Interpreter, Body: chosen.Body}
	if _, err := service.Create(ctx, owner, 0, []Definition{definition}); err != nil {
		t.Fatal(err)
	}
	device := seedDevice(ctx, t, harness, owner)
	base := time.Now().UTC().Add(-time.Hour).Truncate(time.Second)
	apply := func(revision uint64, minute int, value string) {
		t.Helper()
		if err := service.ApplyScriptResult(ctx, device, ScriptResult{DefinitionID: definition.DefinitionID, ScriptRevision: revision, ValueType: "string", Value: value, StartedAt: base.Add(time.Duration(minute) * time.Minute)}); err != nil {
			t.Fatal(err)
		}
	}
	want := func(value string, stale bool, revision int64) {
		t.Helper()
		if got := readStored(ctx, t, harness, device, definition.DefinitionID); got.value != value || got.stale != stale || got.revision != revision || got.lastError != "" {
			t.Fatalf("stored value = %+v, want %s (stale %t) from revision %d", got, value, stale, revision)
		}
	}
	apply(1, 1, "Engineering")
	want(`"Engineering"`, true, 1)
	apply(1, 2, "Sales")
	want(`"Sales"`, true, 1)
	// Choosing the user publishes the next revision, and its result is current.
	definition.Script = &chosen
	if _, err := service.Create(ctx, owner, 1, []Definition{definition}); err != nil {
		t.Fatal(err)
	}
	apply(2, 3, "Sales")
	want(`"Sales"`, false, 2)
}

func TestScriptTypeOnlyEditRequiresAuthorityAndRevisesSource(t *testing.T) {
	t.Parallel()
	harness, service, owner := startRevisionHarness(t)
	ctx := t.Context()
	definition := scripted("Reading", "string", "7")
	if _, err := service.Create(ctx, owner, 0, []Definition{definition}); err != nil {
		t.Fatal(err)
	}
	device := seedDevice(ctx, t, harness, owner)
	observation := ScriptResult{DefinitionID: definition.DefinitionID, ScriptRevision: 1, ValueType: "string", Value: "7", StartedAt: time.Now().UTC().Add(-time.Minute)}
	if err := service.ApplyScriptResult(ctx, device, observation); err != nil {
		t.Fatal(err)
	}
	definition.ValueType = "integer"
	// A custom role may manage attributes but can never hold scripts.manage.
	custom := seedSession(ctx, t, harness, "auditor")
	role := uuid.New()
	pool := harness.ApplicationPool()
	if _, err := pool.Exec(ctx, `INSERT INTO custom_roles(id,name,revision,created_by_user_id,created_at,updated_by_user_id,updated_at) VALUES($1,'Attributes only',1,$2,now(),$2,now())`, role, owner.UserID); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO custom_role_capabilities(role_id,capability) VALUES($1,'custom-attributes.read'),($1,'custom-attributes.manage')`, role); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.AdminPool().Exec(ctx, `UPDATE access_assignments SET role='custom',custom_role_id=$2 WHERE user_id=$1`, custom.UserID, role); err != nil {
		t.Fatal(err)
	}
	if _, err := service.Create(ctx, custom, 1, []Definition{definition}); !errors.Is(err, ErrForbidden) {
		t.Fatalf("a custom role retyped a scripted definition: %v", err)
	}
	published, err := service.Create(ctx, owner, 1, []Definition{definition})
	if err != nil || published.Definitions[0].Script.Revision != 2 {
		t.Fatalf("type-only publication = %+v, %v", published, err)
	}
	if got := readStored(ctx, t, harness, device, definition.DefinitionID); !got.stale || got.value != `"7"` || got.revision != 1 {
		t.Fatalf("last good after type change = %+v", got)
	}
	if err := service.ApplyScriptResult(ctx, device, observation); !errors.Is(err, ErrSupersededScript) {
		t.Fatalf("late observation = %v", err)
	}
	observation.ScriptRevision = 2
	if err := service.ApplyScriptResult(ctx, device, observation); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("current revision with old type = %v", err)
	}
	observation.ValueType = "integer"
	if err := service.ApplyScriptResult(ctx, device, observation); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("string posing as integer = %v", err)
	}
	observation.Value = 7
	if err := service.ApplyScriptResult(ctx, device, observation); err != nil {
		t.Fatal(err)
	}
	if got := readStored(ctx, t, harness, device, definition.DefinitionID); got.stale || got.value != "7" || got.revision != 2 {
		t.Fatalf("retyped reading = %+v", got)
	}
}

// Probe the same row and lock strength as the publisher's UPDATE without
// scheduling a goroutine or relying on a time window.
func assertPublicationBlocked(t *testing.T, harness *testdb.Harness) {
	t.Helper()
	_, err := harness.ApplicationPool().Exec(t.Context(), `SELECT current_revision FROM custom_attribute_state WHERE singleton FOR NO KEY UPDATE NOWAIT`)
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.Code != "55P03" {
		t.Fatalf("publication could interleave with the transaction: %v", err)
	}
}

func TestActiveScriptsHoldPublicationUntilCommit(t *testing.T) {
	t.Parallel()
	harness, service, owner := startRevisionHarness(t)
	ctx := t.Context()
	definition := scripted("Reading", "string", "7")
	if _, err := service.Create(ctx, owner, 0, []Definition{definition}); err != nil {
		t.Fatal(err)
	}
	tx, err := harness.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	scripts, err := ActiveScripts(ctx, tx)
	if err != nil || len(scripts) != 1 || scripts[0].Revision != 1 || scripts[0].ValueType != "string" {
		t.Fatalf("active scripts = %+v, %v", scripts, err)
	}
	assertPublicationBlocked(t, harness)
}

func TestAgentReportsDoNotOverwriteAScriptedValue(t *testing.T) {
	t.Parallel()
	harness, service, owner := startRevisionHarness(t)
	ctx := context.Background()
	definition := scripted("Department", "string", "echo Engineering")
	if _, err := service.Create(ctx, owner, 0, []Definition{definition}); err != nil {
		t.Fatal(err)
	}
	device := seedDevice(ctx, t, harness, owner)
	if err := service.ApplyScriptResult(ctx, device, ScriptResult{DefinitionID: definition.DefinitionID, ScriptRevision: 1, ValueType: "string", Value: "Engineering", StartedAt: time.Now().UTC().Add(-time.Minute)}); err != nil {
		t.Fatal(err)
	}
	report := []byte(`{"hashRevision":"brewmdm.custom-attribute-values/v1","collectedAt":"` + time.Now().UTC().Format(time.RFC3339) + `","values":[{"definitionId":"` + definition.DefinitionID + `","valueType":"string","value":null}]}`)
	if err := service.Report(ctx, device, report); err != nil {
		t.Fatalf("report: %v", err)
	}
	if got := readStored(ctx, t, harness, device, definition.DefinitionID); got.value != `"Engineering"` || got.source != "script" || got.stale {
		t.Fatalf("agent null report changed the scripted value: %+v", got)
	}
}

func TestActiveScriptsListEveryCurrentRevisionByScriptID(t *testing.T) {
	t.Parallel()
	harness, service, owner := startRevisionHarness(t)
	ctx := context.Background()
	kept, retired := scripted("Kept", "boolean", "true"), scripted("Retired", "string", "echo x")
	if _, err := service.Create(ctx, owner, 0, []Definition{kept, retired}); err != nil {
		t.Fatal(err)
	}
	retiredPlain := retired
	retiredPlain.Script = nil
	if _, err := service.Create(ctx, owner, 1, []Definition{kept, retiredPlain}); err != nil {
		t.Fatal(err)
	}
	tx, err := harness.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	scripts, err := ActiveScripts(ctx, tx)
	if err != nil || len(scripts) != 1 || scripts[0].DefinitionID != kept.DefinitionID || scripts[0].ValueType != "boolean" || scripts[0].Revision != 1 || scripts[0].TimeoutMilliseconds != 30000 || scripts[0].OutputBytesPerStream != 4096 {
		t.Fatalf("active scripts = %+v, err = %v", scripts, err)
	}
}

func TestAccessGroupDefinitionScript(t *testing.T) {
	ctx := t.Context()
	h, s, owner := startRevisionHarness(t)
	actor := seedSession(ctx, t, h, "operator")
	testdb.AssignCustomRole(t, h, owner.UserID, actor.UserID, "fleet.read", "custom-attributes.read", "custom-attributes.manage", "scripts.run", "scripts.manage")
	f := scripted("Location", "string", "echo Lab")
	if _, err := s.Create(ctx, actor, 0, []Definition{f}); err != nil {
		t.Fatal(err)
	}
	group := testdb.DeviceAccessGroup(t, h, owner.UserID, actor.UserID, "")
	testdb.SetAccessRule(t, h, owner.UserID, group, `{"predicate":{"fact":"custom_attribute.`+f.DefinitionID+`","op":"equals","value":"Lab"}}`)
	f.Script.Body = "echo Office"
	if _, err := s.Create(ctx, actor, 1, []Definition{f}); !errors.Is(err, ErrForbidden) {
		t.Fatalf("scoped script change: %v", err)
	}
	if _, err := s.Create(ctx, owner, 1, []Definition{f}); err != nil {
		t.Fatal(err)
	}
}

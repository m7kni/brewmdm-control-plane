package baseline

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"regexp"
	"sort"
	"strings"
	"sync"
	"testing"
	"testing/fstest"

	"github.com/google/uuid"

	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func startBaselineSchema(t *testing.T) *testdb.Harness {
	t.Helper()
	entries, err := os.ReadDir("../../../db/schema")
	if err != nil {
		t.Fatal(err)
	}
	files := fstest.MapFS{}
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".sql") {
			continue
		}
		content, err := os.ReadFile("../../../db/schema/" + name) // #nosec G304 -- fragment names come from the schema directory listing.
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		files[name] = &fstest.MapFile{Data: content, Mode: fs.FileMode(0o600)}
	}
	source, err := appschema.Build(files)
	if err != nil {
		t.Fatalf("build baseline schema: %v", err)
	}
	return testdb.StartWithSchema(t, source)
}

func seedBaselineSession(ctx context.Context, t *testing.T, harness *testdb.Harness, role authz.Role) auth.Session {
	t.Helper()
	userID, sessionID := uuid.NewString(), uuid.NewString()
	token := sha256.Sum256([]byte("baseline-browser-token-" + sessionID))
	csrf := sha256.Sum256([]byte("baseline-browser-csrf-" + sessionID))
	pool := harness.ApplicationPool()
	if _, err := pool.Exec(ctx, `WITH person AS (INSERT INTO users(id,state,created_at) VALUES($1,'active',clock_timestamp()) RETURNING id)
 INSERT INTO access_assignments(user_id,role,limited) SELECT id,$2,false FROM person`, userID, role); err != nil {
		t.Fatalf("seed %s user: %v", role, err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO sessions(id,user_id,scope,token_digest,csrf_digest,fresh_at,created_at,last_seen_at,idle_expires_at,absolute_expires_at) VALUES($1,$2,'general',$3,$4,clock_timestamp(),clock_timestamp(),clock_timestamp(),'infinity'::timestamptz,'infinity'::timestamptz)`, sessionID, userID, token[:], csrf[:]); err != nil {
		t.Fatalf("seed %s session: %v", role, err)
	}
	testdb.SignIn(ctx, t, pool, sessionID)
	return auth.Session{ID: sessionID, UserID: userID, Scope: auth.GeneralSession}
}

func newPostgresService(_ context.Context, t *testing.T) (*Service, *PostgresRepository, *testdb.Harness, *testCustody) {
	t.Helper()
	harness := startBaselineSchema(t)
	repository := NewPostgresRepository(harness.ApplicationPool())
	custody := newTestCustody()
	service, err := NewService(repository, custody, newTwoRevisions(t), testLimits(t))
	if err != nil {
		t.Fatal(err)
	}
	return service, repository, harness, custody
}

func tableText(ctx context.Context, t *testing.T, harness *testdb.Harness, table string) string {
	t.Helper()
	var dump string
	// #nosec G201 -- the table name is a test constant.
	query := fmt.Sprintf(`SELECT COALESCE(string_agg(row_to_json(t)::text, E'\n' ORDER BY row_to_json(t)::text), '') FROM %s t`, table)
	if err := harness.MigrationPool().QueryRow(ctx, query).Scan(&dump); err != nil {
		t.Fatalf("dump %s: %v", table, err)
	}
	return withDecodedBytea(dump)
}

// byteaHexPattern matches the "\\x..." form row_to_json gives a bytea column.
var byteaHexPattern = regexp.MustCompile(`\\{1,2}x([0-9a-f]+)`)

// withDecodedBytea appends the decoded bytes of every bytea column to a row
// dump. row_to_json renders bytea as hex, so a plaintext value stored in a
// ciphertext column would otherwise pass a canary scan of the dump.
func withDecodedBytea(dump string) string {
	var out strings.Builder
	out.WriteString(dump)
	for _, match := range byteaHexPattern.FindAllStringSubmatch(dump, -1) {
		if raw, err := hex.DecodeString(match[1]); err == nil {
			out.WriteString("\n")
			out.Write(raw)
		}
	}
	return out.String()
}

// baselineAudit is the central audit feed restricted to baseline facts.
const baselineAudit = `(SELECT event_type, actor_user_id, actor_device_id, subject_id, occurred_at, data FROM audit_events WHERE event_type LIKE 'mdm.baseline.%')`

func TestPostgresBindingsAreSealedAtRestAndRoundTrip(t *testing.T) {
	ctx := context.Background()
	service, _, harness, _ := newPostgresService(ctx, t)
	owner := seedBaselineSession(ctx, t, harness, authz.Owner)
	original := canaryBinding(t)

	var summaries []BindingSummary
	for range 3 {
		summary, err := service.SaveBinding(ctx, owner, original)
		if err != nil {
			t.Fatal(err)
		}
		summaries = append(summaries, summary)
	}
	for i, summary := range summaries {
		if summary.Revision != int64(i+1) || summary.Values != len(original.Values) || summary.Grants != len(original.PPPC) || summary.CreatedAt.IsZero() {
			t.Fatalf("summary %d = %+v", i, summary)
		}
	}
	loaded, err := service.LoadBinding(ctx, owner, 2)
	if err != nil {
		t.Fatal(err)
	}
	want := original
	want.Revision = 2
	wantDigest, _ := normalizeBinding(want).digest()
	gotDigest, _ := loaded.digest()
	if loaded.Revision != 2 || wantDigest != gotDigest {
		t.Fatal("stored binding did not round trip")
	}

	// Nothing in either table, in any column, is plaintext.
	assertNoCanary(t, "binding table", tableText(ctx, t, harness, "mdm_baseline_binding_revisions"))
	assertNoCanary(t, "audit feed", tableText(ctx, t, harness, baselineAudit))

	page, err := service.ListBindings(ctx, owner, 0, 2)
	if err != nil || len(page.Revisions) != 2 || page.NextCursor != 2 {
		t.Fatalf("page = %+v, %v", page, err)
	}
	encoded, _ := json.Marshal(page)
	assertNoCanary(t, "binding page", string(encoded))

	// The application role can append but never rewrite or remove a revision, and
	// cannot rewrite a recorded audit fact.
	pool := harness.ApplicationPool()
	for _, statement := range []string{
		`UPDATE mdm_baseline_binding_revisions SET value_count = 0`,
		`DELETE FROM mdm_baseline_binding_revisions`,
		`UPDATE audit_events SET data = '{}' WHERE event_type LIKE 'mdm.baseline.%'`,
	} {
		if _, err := pool.Exec(ctx, statement); err == nil {
			t.Errorf("application role ran %q", statement)
		}
	}

	var events []string
	rows, err := harness.MigrationPool().Query(ctx, `SELECT event_type || ':' || COALESCE(data->>'bindingRevision', '-') FROM audit_events WHERE event_type LIKE 'mdm.baseline.%'`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var event string
		if err := rows.Scan(&event); err != nil {
			t.Fatal(err)
		}
		events = append(events, event)
	}
	sort.Strings(events)
	wantEvents := []string{"mdm.baseline.binding-read:2", "mdm.baseline.binding-saved:1", "mdm.baseline.binding-saved:2", "mdm.baseline.binding-saved:3"}
	if fmt.Sprint(events) != fmt.Sprint(wantEvents) {
		t.Fatalf("audit events = %v, want %v", events, wantEvents)
	}
}

func TestPostgresRejectsTamperedCiphertextRows(t *testing.T) {
	ctx := context.Background()
	service, _, harness, _ := newPostgresService(ctx, t)
	owner := seedBaselineSession(ctx, t, harness, authz.Owner)
	for range 2 {
		if _, err := service.SaveBinding(ctx, owner, canaryBinding(t)); err != nil {
			t.Fatal(err)
		}
	}
	// Move row 1's ciphertext onto row 2 as the schema owner could.
	if _, err := harness.MigrationPool().Exec(ctx, `
		UPDATE mdm_baseline_binding_revisions AS target
		SET nonce = source.nonce, ciphertext = source.ciphertext, tag = source.tag
		FROM mdm_baseline_binding_revisions AS source
		WHERE target.revision = 2 AND source.revision = 1`); err != nil {
		t.Fatal(err)
	}
	if _, err := service.LoadBinding(ctx, owner, 2); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("moved ciphertext error = %v, want ErrUnavailable", err)
	}
	if _, err := service.LoadBinding(ctx, owner, 1); err != nil {
		t.Fatalf("untouched row: %v", err)
	}
}

func TestPostgresDeniesOtherRolesAndWritesNothing(t *testing.T) {
	ctx := context.Background()
	service, repository, harness, _ := newPostgresService(ctx, t)
	owner := seedBaselineSession(ctx, t, harness, authz.Owner)
	if _, err := service.SaveBinding(ctx, owner, canaryBinding(t)); err != nil {
		t.Fatal(err)
	}
	before := tableText(ctx, t, harness, baselineAudit)

	unknown := auth.Session{ID: uuid.NewString(), UserID: uuid.NewString(), Scope: auth.GeneralSession}
	wrongScope := owner
	wrongScope.Scope = authz.SessionScope("recovery")
	malformed := auth.Session{ID: "not-a-uuid", UserID: owner.UserID, Scope: auth.GeneralSession}
	sessions := map[string]auth.Session{
		"auditor":     seedBaselineSession(ctx, t, harness, authz.Auditor),
		"operator":    seedBaselineSession(ctx, t, harness, authz.Operator),
		"unknown":     unknown,
		"wrong scope": wrongScope,
		"malformed":   malformed,
	}
	for name, session := range sessions {
		calls := map[string]func() error{
			"save":      func() error { _, err := service.SaveBinding(ctx, session, canaryBinding(t)); return err },
			"load":      func() error { _, err := service.LoadBinding(ctx, session, 1); return err },
			"list":      func() error { _, err := service.ListBindings(ctx, session, 0, 5); return err },
			"export":    func() error { _, err := service.Export(ctx, session, currentRevision, TemplateLaptop); return err },
			"diff":      func() error { _, err := service.Diff(ctx, session, currentRevision, "2026.11.1"); return err },
			"revisions": func() error { _, err := service.Revisions(ctx, session); return err },
		}
		for call, run := range calls {
			if err := run(); !errors.Is(err, ErrForbidden) {
				t.Errorf("%s %s = %v, want ErrForbidden", name, call, err)
			}
		}
	}
	if after := tableText(ctx, t, harness, baselineAudit); after != before {
		t.Fatal("a denied request wrote an audit row")
	}
	admin := seedBaselineSession(ctx, t, harness, authz.Admin)
	if _, err := service.Export(ctx, admin, currentRevision, TemplateLaptop); err != nil {
		t.Fatalf("admin export = %v", err)
	}
	var count int
	if err := harness.MigrationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_baseline_binding_revisions`).Scan(&count); err != nil || count != 1 {
		t.Fatalf("binding rows = %d, %v", count, err)
	}
	if _, err := service.SaveBinding(ctx, admin, canaryBinding(t)); err != nil {
		t.Fatalf("admin save = %v", err)
	}
	if _, err := service.LoadBinding(ctx, admin, 1); err != nil {
		t.Fatalf("admin load = %v", err)
	}
	if _, err := service.ListBindings(ctx, admin, 0, 5); err != nil {
		t.Fatalf("admin list = %v", err)
	}
	if _, err := (*PostgresRepository)(nil).ReadBinding(ctx, owner, 1); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("nil repository error = %v", err)
	}
	_ = repository
}

// A binding save is secret ingress: it needs a fresh session of an Owner whose
// provider identity is active, not only an Owner holding the capability. An
// Owner whose proof is stale may still list summaries; nothing is written or
// audited.
func TestPostgresSaveRequiresAFreshOwnerSession(t *testing.T) {
	ctx := context.Background()
	service, _, harness, _ := newPostgresService(ctx, t)
	pool := harness.MigrationPool()
	unproved := seedBaselineSession(ctx, t, harness, authz.Owner)
	if _, err := pool.Exec(ctx, `UPDATE sessions SET oidc_identity_id = NULL WHERE id = $1`, unproved.ID); err != nil {
		t.Fatal(err)
	}
	stale := seedBaselineSession(ctx, t, harness, authz.Owner)
	if _, err := pool.Exec(ctx, `UPDATE sessions SET fresh_at = clock_timestamp() - interval '1 day' WHERE id = $1`, stale.ID); err != nil {
		t.Fatal(err)
	}
	disabled := seedBaselineSession(ctx, t, harness, authz.Owner)
	if _, err := pool.Exec(ctx, `UPDATE oidc_identities SET state = 'disabled', disabled_at = clock_timestamp() WHERE user_id = $1`, disabled.UserID); err != nil {
		t.Fatal(err)
	}
	before := tableText(ctx, t, harness, baselineAudit)
	for name, session := range map[string]auth.Session{"session without an identity": unproved, "stale Owner": stale, "disabled identity": disabled} {
		if _, err := service.SaveBinding(ctx, session, canaryBinding(t)); !errors.Is(err, ErrForbidden) {
			t.Errorf("%s save = %v, want ErrForbidden", name, err)
		}
	}
	// The aged-proof refusal is the step-up one, so the console prompts in
	// place (#1550).
	if signal := auth.WithStepUpSignal(ctx); !errors.Is(func() error { _, err := service.SaveBinding(signal, stale, canaryBinding(t)); return err }(), ErrForbidden) || !auth.StepUpRequired(signal) {
		t.Fatal("stale Owner save was not refused as step-up-required")
	}
	if _, err := service.ListBindings(ctx, stale, 0, 5); err != nil {
		t.Fatalf("stale Owner list = %v, want the value-free summaries", err)
	}
	if after := tableText(ctx, t, harness, baselineAudit); after != before {
		t.Fatal("a refused save wrote an audit row")
	}
	var count int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM mdm_baseline_binding_revisions`).Scan(&count); err != nil || count != 0 {
		t.Fatalf("binding rows = %d, %v", count, err)
	}
	fresh := seedBaselineSession(ctx, t, harness, authz.Owner)
	if summary, err := service.SaveBinding(ctx, fresh, canaryBinding(t)); err != nil || summary.Revision != 1 {
		t.Fatalf("fresh Owner save = %+v, %v", summary, err)
	}
}

func TestPostgresConcurrentSavesGetDistinctSequentialRevisions(t *testing.T) {
	ctx := context.Background()
	service, _, harness, _ := newPostgresService(ctx, t)
	owner := seedBaselineSession(ctx, t, harness, authz.Owner)
	const writers = 8
	var wg sync.WaitGroup
	revisions := make(chan int64, writers)
	failures := make(chan error, writers)
	for range writers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			summary, err := service.SaveBinding(ctx, owner, Binding{Values: []BoundValue{{Row: "laptop/firewall", Placeholder: "<tenant-value>", Value: "v"}}})
			if err != nil {
				failures <- err
				return
			}
			revisions <- summary.Revision
		}()
	}
	wg.Wait()
	close(revisions)
	close(failures)
	for err := range failures {
		t.Errorf("concurrent save: %v", err)
	}
	var got []int64
	for revision := range revisions {
		got = append(got, revision)
	}
	sort.Slice(got, func(i, j int) bool { return got[i] < got[j] })
	for i, revision := range got {
		if revision != int64(i+1) {
			t.Fatalf("revisions = %v, want 1..%d", got, writers)
		}
	}
	for revision := int64(1); revision <= writers; revision++ {
		if _, err := service.LoadBinding(ctx, owner, revision); err != nil {
			t.Fatalf("load %d: %v", revision, err)
		}
	}
}

func TestPostgresExportAndDiffAuditInTheServingTransaction(t *testing.T) {
	ctx := context.Background()
	service, repository, harness, _ := newPostgresService(ctx, t)
	owner := seedBaselineSession(ctx, t, harness, authz.Owner)

	export, err := service.Export(ctx, owner, currentRevision, TemplateServer)
	if err != nil {
		t.Fatal(err)
	}
	again, _ := service.Export(ctx, owner, currentRevision, TemplateServer)
	diff, err := service.Diff(ctx, owner, currentRevision, "2026.11.1")
	if err != nil {
		t.Fatal(err)
	}
	if string(export.Body) != string(again.Body) {
		t.Fatal("same-revision export is not byte stable through the database path")
	}
	if _, err := service.Revisions(ctx, owner); err != nil {
		t.Fatal(err)
	}

	var exports, diffs, listed int
	var exportBytes, diffBytes int
	if err := harness.MigrationPool().QueryRow(ctx, `
		SELECT count(*) FILTER (WHERE event_type = 'mdm.baseline.export-served'), count(*) FILTER (WHERE event_type = 'mdm.baseline.diff-served'), count(*) FILTER (WHERE event_type NOT IN ('mdm.baseline.export-served', 'mdm.baseline.diff-served')),
		       COALESCE(max((data->>'responseBytes')::int) FILTER (WHERE event_type = 'mdm.baseline.export-served'), 0), COALESCE(max((data->>'responseBytes')::int) FILTER (WHERE event_type = 'mdm.baseline.diff-served'), 0)
		FROM audit_events WHERE event_type LIKE 'mdm.baseline.%'`).Scan(&exports, &diffs, &listed, &exportBytes, &diffBytes); err != nil {
		t.Fatal(err)
	}
	if exports != 2 || diffs != 1 || listed != 0 || exportBytes != len(export.Body) || diffBytes != len(diff.Body) {
		t.Fatalf("audit counts exports=%d diffs=%d other=%d bytes=%d/%d", exports, diffs, listed, exportBytes, diffBytes)
	}
	var diffRow, exportRow string
	if err := harness.MigrationPool().QueryRow(ctx, `SELECT (data->>'from') || '>' || (data->>'to') FROM audit_events WHERE event_type = 'mdm.baseline.diff-served'`).Scan(&diffRow); err != nil || diffRow != currentRevision+">2026.11.1" {
		t.Fatalf("diff audit row = %q, %v", diffRow, err)
	}
	if err := harness.MigrationPool().QueryRow(ctx, `SELECT DISTINCT (data->>'revision') || '/' || (data->>'template') FROM audit_events WHERE event_type = 'mdm.baseline.export-served'`).Scan(&exportRow); err != nil || exportRow != currentRevision+"/server" {
		t.Fatalf("export audit row = %q, %v", exportRow, err)
	}
	var actors int
	if err := harness.MigrationPool().QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE event_type LIKE 'mdm.baseline.%' AND actor_user_id = $1 AND subject_id IS NULL AND actor_device_id IS NULL`, owner.UserID).Scan(&actors); err != nil || actors != 3 {
		t.Fatalf("owner-attributed audit rows = %d, %v", actors, err)
	}
	assertNoCanary(t, "audit feed", tableText(ctx, t, harness, baselineAudit))

	// A producer that fails releases nothing and audits nothing.
	before := tableText(ctx, t, harness, baselineAudit)
	_, err = repository.Serve(ctx, owner,
		func(int) AuditEvent {
			return AuditEvent{Name: AuditExportServed, Template: TemplateServer, ManifestRevision: currentRevision}
		},
		func() ([]byte, error) { return nil, ErrTooLarge })
	if !errors.Is(err, ErrTooLarge) || tableText(ctx, t, harness, baselineAudit) != before {
		t.Fatalf("failed producer: error = %v, audit changed = %v", err, tableText(ctx, t, harness, baselineAudit) != before)
	}
}

func TestCentralAuditFeedRefusesAnythingButClosedBaselineFacts(t *testing.T) {
	ctx := context.Background()
	_, _, harness, _ := newPostgresService(ctx, t)
	owner := seedBaselineSession(ctx, t, harness, authz.Owner)
	const insert = `INSERT INTO audit_events(event_type, actor_user_id, actor_device_id, subject_id, occurred_at, data) VALUES($1, $2, NULL, NULL, clock_timestamp(), $3::jsonb)`
	good := map[string]string{
		"mdm.baseline.binding-saved": `{"schemaVersion":1,"bindingRevision":3}`,
		"mdm.baseline.binding-read":  `{"schemaVersion":1,"bindingRevision":3}`,
		"mdm.baseline.export-served": `{"schemaVersion":1,"revision":"2026.10.1","template":"laptop","responseBytes":1200}`,
		"mdm.baseline.diff-served":   `{"schemaVersion":1,"from":"2026.10.1","to":"2026.11.1","responseBytes":90}`,
	}
	for event, data := range good {
		if _, err := harness.MigrationPool().Exec(ctx, insert, event, owner.UserID, data); err != nil {
			t.Errorf("closed fact %s refused: %v", event, err)
		}
	}
	bad := []struct{ name, event, data string }{
		{"unknown baseline event", "mdm.baseline.canary", `{"schemaVersion":1}`},
		{"canary revision", "mdm.baseline.export-served", `{"schemaVersion":1,"revision":"CANARY-SECRET-7f3a91","template":"laptop","responseBytes":10}`},
		{"canary template", "mdm.baseline.export-served", `{"schemaVersion":1,"revision":"2026.10.1","template":"canary-account-4412","responseBytes":10}`},
		{"canary diff label", "mdm.baseline.diff-served", `{"schemaVersion":1,"from":"2026.10.1","to":"/Users/canary-owner","responseBytes":10}`},
		{"extra key", "mdm.baseline.export-served", `{"schemaVersion":1,"revision":"2026.10.1","template":"laptop","responseBytes":10,"canary":"x"}`},
		{"missing key", "mdm.baseline.export-served", `{"schemaVersion":1,"revision":"2026.10.1","template":"laptop"}`},
		{"oversize", "mdm.baseline.export-served", `{"schemaVersion":1,"revision":"2026.10.1","template":"laptop","responseBytes":16777217}`},
		{"string bytes", "mdm.baseline.diff-served", `{"schemaVersion":1,"from":"2026.10.1","to":"2026.11.1","responseBytes":"10"}`},
		{"binding extra key", "mdm.baseline.binding-saved", `{"schemaVersion":1,"bindingRevision":3,"value":"CANARY-SECRET-7f3a91"}`},
		{"binding zero", "mdm.baseline.binding-read", `{"schemaVersion":1,"bindingRevision":0}`},
		{"binding string", "mdm.baseline.binding-read", `{"schemaVersion":1,"bindingRevision":"3"}`},
		{"wrong schema version", "mdm.baseline.binding-read", `{"schemaVersion":2,"bindingRevision":3}`},
		{"empty data", "mdm.baseline.binding-read", `{}`},
	}
	for _, c := range bad {
		if _, err := harness.MigrationPool().Exec(ctx, insert, c.event, owner.UserID, c.data); err == nil {
			t.Errorf("%s: central audit feed accepted the row", c.name)
		}
	}
	// Actor and subject shape: a baseline fact needs a user actor and no subject or device.
	for name, statement := range map[string]string{
		"no actor":     `INSERT INTO audit_events(event_type, occurred_at, data) VALUES('mdm.baseline.binding-read', clock_timestamp(), '{"schemaVersion":1,"bindingRevision":3}')`,
		"with subject": `INSERT INTO audit_events(event_type, actor_user_id, subject_id, occurred_at, data) VALUES('mdm.baseline.binding-read', $1, $1, clock_timestamp(), '{"schemaVersion":1,"bindingRevision":3}')`,
	} {
		args := []any{}
		if strings.Contains(statement, "$1") {
			args = append(args, owner.UserID)
		}
		if _, err := harness.MigrationPool().Exec(ctx, statement, args...); err == nil {
			t.Errorf("%s: central audit feed accepted the row", name)
		}
	}
	// The prior vocabulary still works and an unrelated unknown event is still refused.
	if _, err := harness.MigrationPool().Exec(ctx, `INSERT INTO audit_events(event_type, occurred_at) VALUES('foundation.started', clock_timestamp())`); err != nil {
		t.Errorf("prior event refused after wrapping: %v", err)
	}
	if _, err := harness.MigrationPool().Exec(ctx, `INSERT INTO audit_events(event_type, occurred_at) VALUES('mdm.baseline.', clock_timestamp())`); err == nil {
		t.Error("an unlisted event type was accepted")
	}
}

// probeCustody runs hook on every seal, standing in for the real custody's
// own pooled database read.
type probeCustody struct {
	*testCustody
	hook func(recordID string)
}

func (c *probeCustody) SealMDMBaselineBinding(ctx context.Context, recordID string, plaintext []byte) (brewcrypto.SealedMDMBaselineBinding, error) {
	if c.hook != nil {
		c.hook(recordID)
	}
	return c.testCustody.SealMDMBaselineBinding(ctx, recordID, plaintext)
}

// Key custody must never run while the save holds the revision lock (and so
// its write transaction): the real custody reads the DEK envelope through the
// same pool. The probe sees the advisory lock, which pg_locks shows to every role.
func TestPostgresSealsWithNoAdvisoryLockHeld(t *testing.T) {
	ctx := context.Background()
	harness := startBaselineSchema(t)
	owner := seedBaselineSession(ctx, t, harness, authz.Owner)
	var locks int
	custody := &probeCustody{testCustody: newTestCustody()}
	custody.hook = func(string) {
		// The revision lock is an advisory lock visible to every role. Held here,
		// it would mean sealing runs inside the save's write transaction.
		if err := harness.MigrationPool().QueryRow(ctx, `SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND granted`).Scan(&locks); err != nil {
			t.Errorf("probe: %v", err)
		}
	}
	service, err := NewService(NewPostgresRepository(harness.ApplicationPool()), custody, PublishedCatalogue(), testLimits(t))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.SaveBinding(ctx, owner, canaryBinding(t)); err != nil {
		t.Fatal(err)
	}
	if locks != 0 {
		t.Fatalf("sealed under %d advisory locks", locks)
	}
}

// A concurrent save that moves the next revision while this one is being sealed
// makes the save seal again for the new revision: the revision inside the
// authenticated plaintext always equals the stored one.
func TestPostgresResealsWhenAConcurrentSaveMovesTheRevision(t *testing.T) {
	ctx := context.Background()
	harness := startBaselineSchema(t)
	owner := seedBaselineSession(ctx, t, harness, authz.Owner)
	repository := NewPostgresRepository(harness.ApplicationPool())
	plain, err := NewService(repository, newTestCustody(), PublishedCatalogue(), testLimits(t))
	if err != nil {
		t.Fatal(err)
	}
	custody := &probeCustody{testCustody: newTestCustody()}
	seals := 0
	custody.hook = func(string) {
		seals++
		if seals == 1 {
			if _, err := plain.SaveBinding(ctx, owner, Binding{}); err != nil {
				t.Errorf("competing save: %v", err)
			}
		}
	}
	service, err := NewService(repository, custody, PublishedCatalogue(), testLimits(t))
	if err != nil {
		t.Fatal(err)
	}
	summary, err := service.SaveBinding(ctx, owner, canaryBinding(t))
	if err != nil {
		t.Fatal(err)
	}
	if summary.Revision != 2 || seals != 2 {
		t.Fatalf("revision = %d after %d seals, want 2 after 2", summary.Revision, seals)
	}
	// Both custodies share one key, so the competing writer's and this
	// writer's rows both open, each with its own revision.
	loaded, err := plain.LoadBinding(ctx, owner, 2)
	if err != nil || loaded.Revision != 2 || len(loaded.Values) != len(canaryBinding(t).Values) {
		t.Fatalf("resealed revision did not open: %v", err)
	}
}

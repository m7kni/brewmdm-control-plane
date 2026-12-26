package httpapi

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"regexp"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/baseline"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

// fixedBaselineSessions answers every browser credential with one seeded
// database session, so the real repository decides authority.
type fixedBaselineSessions struct{ session auth.Session }

func (s fixedBaselineSessions) AuthorizeSession(context.Context, []byte, []byte, authz.SessionScope) (auth.Session, error) {
	return s.session, nil
}

// startFullBaselineHarness returns a harness holding the current schema, built
// with Build, on its own clone of the binary's template.
func startFullBaselineHarness(t *testing.T) *testdb.Harness {
	t.Helper()
	entries, err := os.ReadDir("../../db/schema")
	if err != nil {
		t.Fatal(err)
	}
	files := fstest.MapFS{}
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".sql") {
			continue
		}
		content, err := os.ReadFile("../../db/schema/" + name) // #nosec G304 -- fragment names come from the schema directory listing.
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		files[name] = &fstest.MapFile{Data: content, Mode: fs.FileMode(0o600)}
	}
	source, err := appschema.Build(files)
	if err != nil {
		t.Fatalf("build schema: %v", err)
	}
	return testdb.StartWithSchema(t, source)
}

// seedBaselineOwnerSession seeds an Owner with a fresh general session. Without
// signedIn no provider proved the session, so it carries no authority.
func seedBaselineOwnerSession(ctx context.Context, t *testing.T, harness *testdb.Harness, signedIn bool) auth.Session {
	t.Helper()
	userID, sessionID := uuid.NewString(), uuid.NewString()
	token := sha256.Sum256([]byte("baseline-binding-token-" + sessionID))
	csrf := sha256.Sum256([]byte("baseline-binding-csrf-" + sessionID))
	pool := harness.ApplicationPool()
	if _, err := pool.Exec(ctx, `WITH person AS (INSERT INTO users(id,state,created_at) VALUES($1,'active',clock_timestamp()) RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,'owner',false FROM person`, userID); err != nil {
		t.Fatalf("seed owner: %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO sessions(id,user_id,scope,token_digest,csrf_digest,fresh_at,created_at,last_seen_at,idle_expires_at,absolute_expires_at) VALUES($1,$2,'general',$3,$4,clock_timestamp(),clock_timestamp(),clock_timestamp(),'infinity'::timestamptz,'infinity'::timestamptz)`, sessionID, userID, token[:], csrf[:]); err != nil {
		t.Fatalf("seed session: %v", err)
	}
	if signedIn {
		testdb.SignIn(ctx, t, pool, sessionID)
	}
	return auth.Session{ID: sessionID, UserID: userID, Scope: auth.GeneralSession}
}

func baselineTableText(ctx context.Context, t *testing.T, harness *testdb.Harness, query string) string {
	t.Helper()
	var dump string
	if err := harness.MigrationPool().QueryRow(ctx, `SELECT COALESCE(string_agg(row_to_json(t)::text, E'\n' ORDER BY row_to_json(t)::text), '') FROM (`+query+`) t`).Scan(&dump); err != nil {
		t.Fatalf("dump: %v", err)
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

// TestOwnerBaselineBindingSaveCanaryAgainstPostgres runs the write-only route
// over the real Postgres repository and central audit feed. A fresh
// Owner save stores one sealed revision and one value-free audit row; an
// Owner session no provider proved is refused with 403 and writes nothing. The canary is in
// neither response, no audit row, no stored column and no captured log line.
func TestOwnerBaselineBindingSaveCanaryAgainstPostgres(t *testing.T) {
	ctx := context.Background()
	harness := startFullBaselineHarness(t)
	logs, logger := captureBaselineLogs(t)
	service, err := baseline.NewService(baseline.NewPostgresRepository(harness.ApplicationPool()), baselineCustody{}, baseline.PublishedCatalogue(), baselineLimits(t))
	if err != nil {
		t.Fatal(err)
	}
	route := func(session auth.Session) http.Handler {
		router := chiRouterForBaseline(t, fixedBaselineSessions{session: session}, service)
		return RequestLoggingMiddleware(logger)(router)
	}

	unproved := seedBaselineOwnerSession(ctx, t, harness, false)
	refused := serveBaseline(route(unproved), baselinePut(baselineCanaryBody()))
	if refused.Code != http.StatusForbidden {
		t.Fatalf("unproved Owner save status=%d body=%s", refused.Code, refused.Body.String())
	}
	if rows := baselineTableText(ctx, t, harness, `SELECT * FROM audit_events WHERE event_type LIKE 'mdm.baseline.%'`); rows != "" {
		t.Fatalf("a refused save wrote audit rows: %d bytes", len(rows))
	}

	owner := seedBaselineOwnerSession(ctx, t, harness, true)
	saved := serveBaseline(route(owner), baselinePut(baselineCanaryBody()))
	if saved.Code != http.StatusOK || !strings.Contains(saved.Body.String(), `"revision":1`) {
		t.Fatalf("Owner save status=%d body=%s", saved.Code, saved.Body.String())
	}
	auditRows := baselineTableText(ctx, t, harness, `SELECT event_type, actor_user_id, actor_device_id, subject_id, data FROM audit_events WHERE event_type LIKE 'mdm.baseline.%'`)
	if strings.Count(auditRows, "mdm.baseline.binding-saved") != 1 || strings.Count(auditRows, "\n") != 0 {
		t.Fatalf("audit rows = %s", auditRows)
	}
	allAudit := baselineTableText(ctx, t, harness, `SELECT * FROM audit_events`)
	stored := baselineTableText(ctx, t, harness, `SELECT * FROM mdm_baseline_binding_revisions`)
	for surface, data := range map[string]string{
		"refused body": refused.Body.String(), "refused headers": fmt.Sprint(refused.Header()),
		"saved body": saved.Body.String(), "saved headers": fmt.Sprint(saved.Header()),
		"audit_events": allAudit, "stored revision row": stored, "server logs": logs.String(),
	} {
		assertNoBindingCanary(t, surface, data)
	}
	if logs.Len() == 0 {
		t.Fatal("no server log captured, so the log check would be vacuous")
	}
}

func chiRouterForBaseline(t *testing.T, sessions OwnerEnrollmentSessions, service OwnerBaselineService) http.Handler {
	t.Helper()
	router := chi.NewRouter()
	if err := MountOwnerBaselineRoutes(router, OwnerBaselineRoutesConfig{Sessions: sessions, Service: service, ExpectedOrigin: baselineOrigin, Limits: baselineLimits(t)}); err != nil {
		t.Fatal(err)
	}
	return router
}

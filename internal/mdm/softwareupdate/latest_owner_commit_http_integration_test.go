package softwareupdate_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/fstest"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/softwareupdate"
	"github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/m7kni/brewmdm-protocol/go/browserauth"
)

// Only the PostgreSQL network edge is faulted: the server either receives the
// real COMMIT and loses its reply, or never receives it. Status loss closes the
// independent pg_xact_status query, not a fake transaction/status callback.
type resolveCommitFault struct {
	lostAck, loseStatus bool
	fired, statusFired  atomic.Bool
}
type resolveCommitSocket struct {
	net.Conn
	readMu  sync.Mutex // Owns reader and pending, not the underlying connection.
	reader  *bufio.Reader
	pending []byte
	fault   *resolveCommitFault
	wrote   bool
	armed   atomic.Bool // Set by the writer, read by pgx's reader.
}

func (c *resolveCommitSocket) Write(b []byte) (int, error) {
	if strings.Contains(string(b), "pg_xact_status") && c.fault.loseStatus {
		c.fault.statusFired.Store(true)
		_ = c.Close()
		return 0, io.ErrClosedPipe
	}
	if strings.Contains(string(b), "UPDATE mdm_update_latest_intents") {
		c.wrote = true
	}
	if len(b) > 5 && b[0] == 'Q' {
		statement := strings.TrimRight(string(b[5:]), "\x00")
		switch {
		case strings.EqualFold(statement, "commit") && c.wrote && c.fault.fired.CompareAndSwap(false, true):
			if !c.fault.lostAck {
				_ = c.Close()
				return 0, io.ErrClosedPipe
			}
			c.armed.Store(true)
		case strings.EqualFold(statement, "commit"), strings.EqualFold(statement, "rollback"):
			c.wrote = false
		}
	}
	return c.Conn.Write(b)
}
func (c *resolveCommitSocket) Read(b []byte) (int, error) {
	// pgx's cleanup drain can overlap a background read. Close and deadlines
	// must still be able to interrupt a blocked read without taking readMu.
	c.readMu.Lock()
	defer c.readMu.Unlock()

	if len(c.pending) == 0 {
		header := make([]byte, 5)
		if _, err := io.ReadFull(c.reader, header); err != nil {
			return 0, err
		}
		size := binary.BigEndian.Uint32(header[1:])
		if size < 4 || size > 1<<24 {
			return 0, io.ErrUnexpectedEOF
		}
		payload := make([]byte, int(size)-4)
		if _, err := io.ReadFull(c.reader, payload); err != nil {
			return 0, err
		}
		if c.armed.Load() && header[0] == 'C' && string(payload) == "COMMIT\x00" {
			_ = c.Close()
			return 0, io.EOF
		}
		c.pending = append(header, payload...)
	}
	n := copy(b, c.pending)
	c.pending = c.pending[n:]
	return n, nil
}

type resolveHTTPDevices struct {
	calls, partialOnCall int
	serverEmpty          bool
}

func (d *resolveHTTPDevices) LatestDevices(context.Context, pgx.Tx) (map[string][]softwareupdate.LatestDevice, bool, error) {
	d.calls++
	devices := map[string][]softwareupdate.LatestDevice{
		"laptop": {{ID: "44444444-4444-4444-8444-444444444444", Hardware: "J700AP", OSVersion: "27.0"}},
		"server": {{ID: "55555555-5555-4555-8555-555555555555", Hardware: "J700AP", OSVersion: "27.0"}},
	}
	if d.serverEmpty {
		delete(devices, "server")
	}
	return devices, d.calls != d.partialOnCall, nil
}

// Source fixtures deliberately use the real schema/application role, session
// authority, resolver, receipt writer and HTTP encoder.
func resolveHTTPFixture(t *testing.T, fault *resolveCommitFault) (*testdb.Harness, *softwareupdate.LatestOwner, auth.Session) {
	t.Helper()
	return resolveHTTPFixtureWithDevices(t, fault, &resolveHTTPDevices{})
}

func resolveHTTPFixtureWithDevices(t *testing.T, fault *resolveCommitFault, devices *resolveHTTPDevices) (*testdb.Harness, *softwareupdate.LatestOwner, auth.Session) {
	t.Helper()
	ctx := t.Context()
	// Build source files directly while root retains the generated digest sidecar.
	files := fstest.MapFS{}
	paths, err := filepath.Glob("../../../db/schema/*.sql")
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range paths {
		raw, err := os.ReadFile(path) // #nosec G304 -- fixed repository-owned schema glob, not caller input.
		if err != nil {
			t.Fatal(err)
		}
		files[filepath.Base(path)] = &fstest.MapFile{Data: raw}
	}
	source, err := schema.Build(files)
	if err != nil {
		t.Fatal(err)
	}
	h := testdb.StartWithSchema(t, source)
	user, sid := uuid.New(), uuid.New()
	digest := sha256.Sum256(append([]byte("brewmdm.session-token/v1\x00"), bytes.Repeat([]byte{0x22}, int(browserauth.BrowserAuthGeneralSessionTokenBytes))...))
	csrf := sha256.Sum256(append([]byte("brewmdm.session-csrf/v1\x00"), bytes.Repeat([]byte{0x33}, int(browserauth.BrowserAuthGeneralSessionCsrfTokenBytes))...))
	for _, q := range []struct {
		sql  string
		args []any
	}{
		{`WITH person AS (INSERT INTO users(id) VALUES($1) RETURNING id)
 INSERT INTO access_assignments(user_id,role,limited) SELECT id,'owner',false FROM person`, []any{user}},
		{`INSERT INTO sessions(id,user_id,scope,token_digest,csrf_digest,fresh_at,idle_expires_at,absolute_expires_at) VALUES($1,$2,'general',$3,$4,clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp()+interval '1 day')`, []any{sid, user, digest[:], csrf[:]}},
	} {
		if _, err = h.ApplicationPool().Exec(ctx, q.sql, q.args...); err != nil {
			t.Fatal(err)
		}
	}
	testdb.SignIn(ctx, t, h.ApplicationPool(), sid)
	owner := auth.Session{ID: sid.String(), UserID: user.String(), Scope: authz.GeneralSession}
	var posting string
	if err = h.AdminPool().QueryRow(ctx, `SELECT to_char(current_date-30,'YYYY-MM-DD')`).Scan(&posting); err != nil {
		t.Fatal(err)
	}
	body := fmt.Sprintf(`{"PublicAssetSets":{"macOS":[{"ProductVersion":"27.0.1","Build":"26A434","PostingDate":%q,"ExpirationDate":"2099-12-31","SupportedDevices":["J700AP"]}]}}`, posting)
	snapshot := uuid.New()
	fetched := time.Now().UTC().Add(-time.Hour).Truncate(time.Microsecond)
	if _, err = h.AdminPool().Exec(ctx, `INSERT INTO mdm_software_update_catalogue_snapshots(id,source_url,fetched_at,response_status,content_type,body,body_sha256,parser_version) VALUES($1,'https://gdmf.apple.com/v2/pmv',$3,200,'application/json',$2::bytea,sha256($2::bytea),1)`, snapshot, body, fetched); err != nil {
		t.Fatal(err)
	}
	if _, err = h.AdminPool().Exec(ctx, `UPDATE mdm_software_update_catalogue_state SET last_attempt_at=$2,next_attempt_at=$2::timestamptz+interval '24 hours',last_success_at=$2,last_error_code=NULL,current_snapshot_id=$1`, snapshot, fetched); err != nil {
		t.Fatal(err)
	}
	setup, err := softwareupdate.NewLatestOwner(h.ApplicationPool(), devices)
	if err != nil {
		t.Fatal(err)
	}
	for _, role := range []string{"laptop", "server"} {
		if _, err = setup.Set(ctx, owner, softwareupdate.LatestSetRequest{Role: role, Intent: softwareupdate.LatestIntent{DelayDays: 1, DeadlineTime: "17:00:00", MajorUpgrades: softwareupdate.MajorUpgradesInclude}}); err != nil {
			t.Fatal(err)
		}
	}
	cfg := h.ApplicationPool().Config()
	dial := cfg.ConnConfig.DialFunc
	cfg.ConnConfig.DialFunc = func(ctx context.Context, network, address string) (net.Conn, error) {
		conn, err := dial(ctx, network, address)
		if err != nil {
			return nil, err
		}
		return &resolveCommitSocket{Conn: conn, reader: bufio.NewReader(conn), fault: fault}, nil
	}
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	service, err := softwareupdate.NewLatestOwner(pool, devices)
	if err != nil {
		t.Fatal(err)
	}
	return h, service, owner
}

func resolveHTTPCall(t *testing.T, service *softwareupdate.LatestOwner, h *testdb.Harness, key string) *httptest.ResponseRecorder {
	t.Helper()
	router := chi.NewRouter()
	if err := httpapi.MountMDMUpdateLatestRoutes(router, httpapi.MDMUpdateLatestRoutesConfig{ExpectedOrigin: "https://control.example.test", Service: service, Sessions: auth.NewStore(h.ApplicationPool())}); err != nil {
		t.Fatal(err)
	}
	return latestServe(router, latestBrowserRequest(key, latestEmptyResolve, 0x22, 0x33))
}

func latestBrowserRequest(key, body string, sessionByte, csrfByte byte) *http.Request {
	request := httptest.NewRequest(http.MethodPost, latestOrigin+latestResolutionPath, strings.NewReader(body))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Origin", latestOrigin)
	request.Header.Set("Sec-Fetch-Site", "same-origin")
	request.Header.Set("Sec-Fetch-Mode", "cors")
	request.Header.Set("Idempotency-Key", key)
	token := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{sessionByte}, int(browserauth.BrowserAuthGeneralSessionTokenBytes)))
	csrf := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{csrfByte}, int(browserauth.BrowserAuthGeneralSessionCsrfTokenBytes)))
	request.AddCookie(&http.Cookie{Name: "__Host-brewmdm-session", Value: token, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
	request.AddCookie(&http.Cookie{Name: "__Host-brewmdm-csrf", Value: csrf, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
	request.Header.Set("X-CSRF-Token", csrf)
	return request
}

func TestLatestResolveHTTPReconcilesPhysicalCommitFault(t *testing.T) {
	t.Parallel()
	for _, lostAck := range []bool{true, false} {
		t.Run(fmt.Sprintf("lost_ack_%t", lostAck), func(t *testing.T) {
			fault := &resolveCommitFault{lostAck: lostAck}
			h, service, owner := resolveHTTPFixture(t, fault)
			first := resolveHTTPCall(t, service, h, "synthetic-physical-commit-key")
			if !fault.fired.Load() {
				t.Fatal("physical COMMIT fault did not fire")
			}
			if first.Code != http.StatusOK {
				t.Fatalf("resolve=%d %s", first.Code, first.Body.String())
			}
			var body struct {
				softwareupdate.LatestResolveResult
			}
			if err := json.Unmarshal(first.Body.Bytes(), &body); err != nil {
				t.Fatal(err)
			}
			var laptop, server bool
			var receipts int
			if err := h.AdminPool().QueryRow(t.Context(), `SELECT (SELECT resolved_os_version IS NOT NULL FROM mdm_update_latest_intents WHERE role='laptop'),(SELECT resolved_os_version IS NOT NULL FROM mdm_update_latest_intents WHERE role='server'),(SELECT count(*) FROM mdm_update_latest_resolve_receipts)`).Scan(&laptop, &server, &receipts); err != nil {
				t.Fatal(err)
			}
			if laptop != lostAck || !server || receipts != 1 || len(body.Roles) != 2 {
				t.Fatalf("stored laptop=%t server=%t receipts=%d result=%+v", laptop, server, receipts, body.Roles)
			}
			want := softwareupdate.LatestOutcomeRefused
			if lostAck {
				want = softwareupdate.LatestOutcomeCommitted
			}
			if body.Roles[0].Outcome != want || body.Roles[1].Outcome != softwareupdate.LatestOutcomeCommitted {
				t.Fatalf("durable outcomes mismatch: %+v", body.Roles)
			}
			facts := []latestFact{{"server", 1, "stored"}}
			if lostAck {
				facts = append(facts, latestFact{"laptop", 1, "stored"})
			}
			assertLatestBrowserFacts(t, h, owner, facts...)
			replay := resolveHTTPCall(t, service, h, "synthetic-physical-commit-key")
			if replay.Code != http.StatusOK || !bytes.Equal(first.Body.Bytes(), replay.Body.Bytes()) {
				t.Fatalf("receipt did not replay unchanged: %d %s", replay.Code, replay.Body.String())
			}
			assertLatestBrowserFacts(t, h, owner, facts...)
		})
	}
}

func TestLatestResolveHTTPUnknownPhysicalCommitIs503AndNeverReceipted(t *testing.T) {
	t.Parallel()
	fault := &resolveCommitFault{lostAck: true, loseStatus: true}
	h, service, owner := resolveHTTPFixture(t, fault)
	first := resolveHTTPCall(t, service, h, "synthetic-unconfirmed-commit-key")
	if !fault.fired.Load() {
		t.Fatal("physical COMMIT fault did not fire")
	}
	if first.Code != http.StatusServiceUnavailable {
		t.Fatalf("unknown committed outcome must be dependency503, got %d %s", first.Code, first.Body.String())
	}
	if !fault.statusFired.Load() {
		t.Fatal("real reconciliation query was not faulted")
	}
	if strings.Contains(first.Body.String(), "refused") || strings.Contains(first.Body.String(), "pipe") {
		t.Fatalf("guessed outcome/driver detail: %s", first.Body.String())
	}
	var complete, receipts int
	if err := h.AdminPool().QueryRow(t.Context(), `SELECT (SELECT count(*) FROM mdm_update_latest_intents WHERE resolved_os_version IS NOT NULL),(SELECT count(*) FROM mdm_update_latest_resolve_receipts)`).Scan(&complete, &receipts); err != nil {
		t.Fatal(err)
	}
	if complete != 2 || receipts != 0 {
		t.Fatalf("remaining cohorts must run, no guessed receipt: committed=%d receipts=%d", complete, receipts)
	}
	// This independent read proves what committed in this fixture, not what
	// the HTTP caller knew after the status query also failed.
	facts := []latestFact{{"laptop", 1, "stored"}, {"server", 1, "stored"}}
	assertLatestBrowserFacts(t, h, owner, facts...)
	retry := resolveHTTPCall(t, service, h, "synthetic-unconfirmed-commit-key")
	replay := resolveHTTPCall(t, service, h, "synthetic-unconfirmed-commit-key")
	if retry.Code != http.StatusOK || !bytes.Equal(retry.Body.Bytes(), replay.Body.Bytes()) {
		t.Fatalf("same-key retry failed: %d %s", retry.Code, retry.Body.String())
	}
	assertLatestBrowserFacts(t, h, owner, append(facts, latestFact{"laptop", 2, "stored"}, latestFact{"server", 2, "stored"})...)
}

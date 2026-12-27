package httpapi

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	controlsecret "github.com/m7kni/brewmdm-control-plane/internal/endpointsecret"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/m7kni/brewmdm-protocol/go/browserauth"
)

type endpointAuditKey struct{}

func (endpointAuditKey) WithDEK(_ context.Context, fn func([]byte) error) error {
	key := bytes.Repeat([]byte{0x65}, 32)
	defer clear(key)
	return fn(key)
}

type endpointAuditFixture struct {
	h       *testdb.Harness
	router  http.Handler
	ctx     context.Context
	logs    bytes.Buffer
	secrets *controlsecret.Service
}

func newEndpointAuditFixture(t *testing.T) *endpointAuditFixture {
	t.Helper()
	ctx := t.Context()
	f := &endpointAuditFixture{ctx: ctx}
	// Read the candidate fragments: generated schema custody remains with root.
	entries, err := os.ReadDir("../../db/schema")
	if err != nil {
		t.Fatal(err)
	}
	files := fstest.MapFS{}
	for _, entry := range entries {
		if strings.HasSuffix(entry.Name(), ".sql") {
			content, err := os.ReadFile("../../db/schema/" + entry.Name())
			if err != nil {
				t.Fatal(err)
			}
			files[entry.Name()] = &fstest.MapFile{Data: content}
		}
	}
	source, err := appschema.Build(files)
	if err != nil {
		t.Fatal(err)
	}
	f.h = testdb.StartWithSchema(t, source)
	f.exec(t, `WITH person AS (INSERT INTO users(id,state) VALUES('11111111-1111-4111-8111-111111111111','active') RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,'owner',false FROM person`)
	token := bytes.Repeat([]byte{0x11}, int(browserauth.BrowserAuthGeneralSessionTokenBytes))
	csrf := bytes.Repeat([]byte{0x22}, int(browserauth.BrowserAuthGeneralSessionCsrfTokenBytes))
	td := sha256.Sum256(append([]byte("brewmdm.session-token/v1\x00"), token...))
	cd := sha256.Sum256(append([]byte("brewmdm.session-csrf/v1\x00"), csrf...))
	f.exec(t, `INSERT INTO sessions(id,user_id,scope,token_digest,csrf_digest,fresh_at,last_seen_at,idle_expires_at,absolute_expires_at) VALUES('22222222-2222-4222-8222-222222222222','11111111-1111-4111-8111-111111111111','general',$1,$2,clock_timestamp(),clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp()+interval '2 hours')`, td[:], cd[:])
	testdb.SignIn(ctx, t, f.h.MigrationPool(), "22222222-2222-4222-8222-222222222222")
	f.exec(t, `INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,enrollment_approving_owner_user_id,created_at,platform,homebrew_prefix) VALUES('77777777-7777-4777-8777-777777777777','Audit target','test','active','11111111-1111-4111-8111-111111111111',clock_timestamp(),'macos','/opt/homebrew')`)
	cipher, err := controlsecret.NewAESGCMCipher(endpointAuditKey{}, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	service, err := controlsecret.NewService(f.h.ApplicationPool(), cipher, controlsecret.PostgresSessionAuthorizer{})
	if err != nil {
		t.Fatal(err)
	}
	f.secrets = service
	router := chi.NewRouter()
	router.Use(RequestLoggingMiddleware(slog.New(slog.NewJSONHandler(&f.logs, nil))))
	if err := MountEndpointSecretRoutes(router, &EndpointSecretRoutesConfig{Sessions: auth.NewStore(f.h.ApplicationPool()), Owner: service, Agent: endpointSecretAgentStub{}, AgentAuthority: endpointSecretAuthority{}, ExpectedOrigin: endpointTestOrigin}); err != nil {
		t.Fatal(err)
	}
	f.router = router
	return f
}
func (f *endpointAuditFixture) exec(t *testing.T, query string, args ...any) {
	t.Helper()
	if _, err := f.h.MigrationPool().Exec(f.ctx, query, args...); err != nil {
		t.Fatal(err)
	}
}
func (f *endpointAuditFixture) request(method, path, body string) *httptest.ResponseRecorder {
	req := endpointSecretOwnerRequest(method, path, body).WithContext(f.ctx)
	if method == http.MethodGet || method == http.MethodDelete {
		req.Body = nil
		req.Header.Del("Content-Type")
	}
	response := httptest.NewRecorder()
	f.router.ServeHTTP(response, req)
	return response
}
func (f *endpointAuditFixture) auditCount(t *testing.T) int {
	t.Helper()
	var count int
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT count(*) FROM audit_events WHERE event_type='sensitive.value.read'`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	return count
}
func TestEndpointSecretMetadataReadAtomicHTTP(t *testing.T) {
	t.Parallel()
	f := newEndpointAuditFixture(t)
	response := f.request(http.MethodGet, "/api/v1/endpoint-secrets", "")
	if response.Code != http.StatusOK || response.Body.String() != `{"items":[]}`+"\n" {
		t.Fatalf("empty list: %d %s", response.Code, response.Body.String())
	}
	if count := f.auditCount(t); count != 1 {
		t.Fatalf("empty metadata list committed %d sensitive.value.read events; want exactly 1", count)
	}
	f.assertFact(t, "list", "", 0)
}

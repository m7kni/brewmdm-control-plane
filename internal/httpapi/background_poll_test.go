package httpapi

import (
	"bytes"
	"context"
	"crypto/sha256"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/maintenance"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/m7kni/brewmdm-protocol/go/browserauth"
)

type backgroundPollHealth struct{}

func (backgroundPollHealth) Read(context.Context, string, string) (maintenance.HealthView, error) {
	return maintenance.HealthView{}, nil
}

func backgroundPollDigest(label string, value []byte) []byte {
	sum := sha256.Sum256(append([]byte(label+"\x00"), value...))
	return sum[:]
}

// The GET is the health read the console shell polls, served by an authority
// outside this package, so the proof covers the router-level mark.
func TestBackgroundHeaderStopsOnlyAGETFromSlidingIdleExpiry(t *testing.T) {
	t.Parallel()
	const origin = "https://console.example.test"
	harness := startLedgerSchemaHarness(t)
	ctx := t.Context()
	pool := harness.ApplicationPool()
	sessions := auth.NewStore(pool)
	health, err := maintenance.NewHTTPHandler(maintenance.HTTPConfig{Sessions: sessions, Health: backgroundPollHealth{}, ExpectedOrigin: origin})
	if err != nil {
		t.Fatal(err)
	}
	router, err := NewRouter(RouterConfig{ReleaseVersion: "test", Ready: browserRouterReadiness{}, BrowserSessions: sessions, BrowserOrigin: origin, Maintenance: health})
	if err != nil {
		t.Fatal(err)
	}

	user, sessionID := uuid.New(), uuid.New()
	token := bytes.Repeat([]byte{0x41}, int(browserauth.BrowserAuthGeneralSessionTokenBytes))
	csrf := bytes.Repeat([]byte{0x42}, int(browserauth.BrowserAuthGeneralSessionCsrfTokenBytes))
	for _, statement := range []struct {
		sql  string
		args []any
	}{
		{`WITH person AS (INSERT INTO users(id,state) VALUES($1,'active') RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,'owner',false FROM person`, []any{user}},
		{`INSERT INTO sessions(id,user_id,scope,token_digest,csrf_digest,fresh_at,last_seen_at,idle_expires_at,absolute_expires_at) VALUES($1,$2,'general',$3,$4,clock_timestamp(),clock_timestamp(),clock_timestamp()+interval '1 minute',clock_timestamp()+interval '2 hours')`, []any{sessionID, user, backgroundPollDigest("brewmdm.session-token/v1", token), backgroundPollDigest("brewmdm.session-csrf/v1", csrf)}},
	} {
		if _, err := pool.Exec(ctx, statement.sql, statement.args...); err != nil {
			t.Fatal(err)
		}
	}
	testdb.SignIn(ctx, t, pool, sessionID)

	const healthPath = "/api/v1/maintenance/health"
	const mutationPath = "/mutation"
	mutation := backgroundPollMiddleware(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		sessionToken, csrfToken, ok := requiredBrowserCredentials(request)
		if !ok {
			writeFailure(writer, FailureSet{Schema: errInvalidRequest})
			return
		}
		if _, err := sessions.AuthorizeSession(request.Context(), sessionToken, csrfToken, auth.GeneralSession); err != nil {
			writeFailure(writer, FailureSet{Authentication: err})
			return
		}
		writer.WriteHeader(http.StatusNoContent)
	}))
	for _, test := range []struct {
		name    string
		method  string
		path    string
		values  []string
		renewed bool
	}{
		{name: "marked GET", method: http.MethodGet, path: healthPath, values: []string{"1"}},
		{name: "unmarked GET", method: http.MethodGet, path: healthPath, renewed: true},
		{name: "other value", method: http.MethodGet, path: healthPath, values: []string{"0"}, renewed: true},
		{name: "repeated header", method: http.MethodGet, path: healthPath, values: []string{"1", "1"}, renewed: true},
		{name: "list value", method: http.MethodGet, path: healthPath, values: []string{"1,1"}, renewed: true},
		{name: "marked POST", method: http.MethodPost, path: mutationPath, values: []string{"1"}, renewed: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			var before time.Time
			if err := pool.QueryRow(ctx, `UPDATE sessions SET idle_expires_at = clock_timestamp() + interval '1 minute' WHERE id = $1 RETURNING idle_expires_at`, sessionID).Scan(&before); err != nil {
				t.Fatal(err)
			}
			request := mdmDeviceRouteRequest(test.method, test.path)
			if test.method == http.MethodPost {
				request = mdmDeviceRouteRequestWithBody(test.method, test.path, "{}")
				request.Header.Set("Content-Type", "application/json")
				request.Header.Set("Origin", origin)
			}
			for _, value := range test.values {
				request.Header.Add(BackgroundPollHeader, value)
			}
			response := httptest.NewRecorder()
			if test.method == http.MethodPost {
				mutation.ServeHTTP(response, request)
			} else {
				router.ServeHTTP(response, request)
			}
			if response.Code == http.StatusUnauthorized || response.Code == http.StatusBadRequest {
				t.Fatalf("%s %s = %d %s, want an authorized request", test.method, test.path, response.Code, strings.TrimSpace(response.Body.String()))
			}
			var after time.Time
			if err := pool.QueryRow(ctx, `SELECT idle_expires_at FROM sessions WHERE id = $1`, sessionID).Scan(&after); err != nil {
				t.Fatal(err)
			}
			if renewed := after.After(before); renewed != test.renewed {
				t.Fatalf("idle expiry moved from %v to %v: renewed = %v, want %v", before, after, renewed, test.renewed)
			}
		})
	}
}

func mdmDeviceRouteRequestWithBody(method, target, body string) *http.Request {
	base := mdmDeviceRouteRequest(method, target)
	request := httptest.NewRequest(method, target, strings.NewReader(body))
	request.Header = base.Header
	return request
}

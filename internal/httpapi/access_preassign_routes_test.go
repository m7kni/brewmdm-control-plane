package httpapi

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/access"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

type preassignSession struct{ token, csrf []byte }

// POST /api/v1/access/users through the real route, session store, service and
// schema (#1667 AC1): the Owner's explicit assignment of an exact subject.
func TestAccessPreassignRouteRequiresAnElevatedOwnerAndBindsTheActiveConnection(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	source, err := dbschema.Source()
	if err != nil {
		t.Fatal(err)
	}
	h := testdb.StartWithSchema(t, source)
	pool := h.ApplicationPool()
	seed := func(role string, elevated bool) (string, preassignSession) {
		t.Helper()
		userID, sessionID := uuid.NewString(), uuid.NewString()
		if _, err := pool.Exec(ctx, `WITH person AS (INSERT INTO users(id,state) VALUES($1,'active') RETURNING id) INSERT INTO access_assignments(user_id,limited,role) SELECT id,false,$2 FROM person`, userID, role); err != nil {
			t.Fatal(err)
		}
		tokenSeed, csrfSeed := sha256.Sum256([]byte("token:"+sessionID)), sha256.Sum256([]byte("csrf:"+sessionID))
		tokenDigest := sha256.Sum256(append([]byte("brewmdm.session-token/v1\x00"), tokenSeed[:]...))
		csrfDigest := sha256.Sum256(append([]byte("brewmdm.session-csrf/v1\x00"), csrfSeed[:]...))
		fresh := "clock_timestamp()"
		if !elevated {
			fresh = "clock_timestamp() - interval '1 day'"
		}
		if _, err := pool.Exec(ctx, `INSERT INTO sessions (id, user_id, scope, token_digest, csrf_digest, fresh_at, idle_expires_at, absolute_expires_at) VALUES ($1, $2, 'general', $3, $4, `+fresh+`, clock_timestamp() + interval '1 hour', clock_timestamp() + interval '2 hours')`, sessionID, userID, tokenDigest[:], csrfDigest[:]); err != nil {
			t.Fatal(err)
		}
		testdb.SignIn(ctx, t, pool, sessionID)

		return userID, preassignSession{token: tokenSeed[:], csrf: csrfSeed[:]}
	}
	ownerID, owner := seed("owner", true)
	_, operator := seed("operator", true)
	_, aged := seed("owner", false)

	var instanceID string
	if err := pool.QueryRow(ctx, `SELECT instance_id::text FROM brewmdm_instance_identity WHERE singleton`).Scan(&instanceID); err != nil {
		t.Fatal(err)
	}
	keys, err := brewcrypto.NewStaticKeyCustody(brewcrypto.WrappingKey{Version: 1, Material: bytes.Repeat([]byte{0xa1}, brewcrypto.KeyBytes)})
	if err != nil {
		t.Fatal(err)
	}
	manager, err := brewcrypto.NewInstanceDEKManager(instanceID, brewcrypto.NewEnvelopeStore(pool), keys, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := manager.Ready(ctx); err != nil {
		t.Fatal(err)
	}
	cipher, err := brewcrypto.NewTxCipherFactory(instanceID, keys)
	if err != nil {
		t.Fatal(err)
	}
	service := access.NewService(pool, audit.NewPostgresAppender())
	if configure, ok := any(service).(interface {
		SetEmailAssignmentCustody(*brewcrypto.TxCipherFactory)
	}); ok {
		configure.SetEmailAssignmentCustody(cipher)
	}
	router := chi.NewRouter()
	if err := MountAccessLifecycleRoutes(router, &AccessLifecycleRoutesConfig{Sessions: auth.NewStore(pool), Service: service, ExpectedOrigin: "https://control.example.test"}); err != nil {
		t.Fatal(err)
	}
	post := func(session *preassignSession, body, origin string) *httptest.ResponseRecorder {
		t.Helper()
		var reader io.Reader
		if body != "" {
			reader = strings.NewReader(body)
		}
		request := httptest.NewRequest(http.MethodPost, "/api/v1/access/users", reader)
		request.Header.Set("Content-Type", "application/json")
		if origin == "" {
			origin = "https://control.example.test"
		}
		request.Header.Set("Origin", origin)
		request.Header.Set("Sec-Fetch-Site", "same-origin")
		request.Header.Set("Sec-Fetch-Mode", "cors")
		if session != nil {
			csrf := base64.RawURLEncoding.EncodeToString(session.csrf)
			request.AddCookie(&http.Cookie{Name: "__Host-brewmdm-session", Value: base64.RawURLEncoding.EncodeToString(session.token), Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
			request.AddCookie(&http.Cookie{Name: "__Host-brewmdm-csrf", Value: csrf, Path: "/", Secure: true, SameSite: http.SameSiteStrictMode}) // #nosec G124 -- double-submit CSRF cookie must remain browser-readable.
			request.Header.Set("X-CSRF-Token", csrf)
		}
		recorder := httptest.NewRecorder()
		router.ServeHTTP(recorder, request)
		return recorder
	}
	count := func(query string, args ...any) int {
		t.Helper()
		var n int
		if err := pool.QueryRow(ctx, query, args...).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	const assign = `{"scope":{"kind":"fleet"},"subject":"route-subject","role":"auditor"}`
	users := count(`SELECT count(*) FROM users`)

	for name, call := range map[string]struct {
		session *preassignSession
		body    string
		origin  string
		want    int
	}{
		"anonymous":           {nil, assign, "", 401},
		"operator":            {&operator, assign, "", 403},
		"aged proof":          {&aged, assign, "", 403},
		"foreign origin":      {&owner, assign, "https://elsewhere.example.test", 400},
		"missing scope":       {&owner, `{"subject":"x","role":"auditor"}`, "", 400},
		"invalid group list":  {&owner, `{"scope":{"kind":"groups","deviceGroupIds":null},"subject":"x","role":"auditor"}`, "", 400},
		"owner role":          {&owner, `{"scope":{"kind":"fleet"},"subject":"x","role":"owner"}`, "", 400},
		"unknown role":        {&owner, `{"scope":{"kind":"fleet"},"subject":"x","role":"superuser"}`, "", 400},
		"both role kinds":     {&owner, `{"scope":{"kind":"fleet"},"subject":"x","role":"auditor","customRoleId":"` + uuid.NewString() + `"}`, "", 400},
		"neither role kind":   {&owner, `{"scope":{"kind":"fleet"},"subject":"x"}`, "", 400},
		"empty subject":       {&owner, `{"scope":{"kind":"fleet"},"subject":"","role":"auditor"}`, "", 400},
		"malformed custom id": {&owner, `{"scope":{"kind":"fleet"},"subject":"x","customRoleId":"nope"}`, "", 400},
		"unknown field":       {&owner, `{"scope":{"kind":"fleet"},"subject":"x","role":"auditor","issuer":"https://other.example.test"}`, "", 400},
		"trailing content":    {&owner, assign + `{}`, "", 400},
		"no body":             {&owner, "", "", 400},
	} {
		if recorder := post(call.session, call.body, call.origin); recorder.Code != call.want {
			t.Errorf("%s: POST = %d %q, want %d", name, recorder.Code, recorder.Body.String(), call.want)
		}
		if count(`SELECT count(*) FROM users`) != users {
			t.Fatalf("%s created a user", name)
		}
	}

	created := post(&owner, assign, "")
	if created.Code != http.StatusCreated {
		t.Fatalf("assign = %d %q", created.Code, created.Body.String())
	}
	var userID string
	if err := pool.QueryRow(ctx, `SELECT u.id::text FROM users u JOIN access_assignments a ON a.user_id=u.id JOIN oidc_identities i ON i.user_id = u.id JOIN oidc_connections c ON c.id = i.connection_id AND c.issuer = i.issuer AND c.state = 'active' WHERE i.subject = 'route-subject' AND a.role = 'auditor' AND a.role_source = 'local'`).Scan(&userID); err != nil {
		t.Fatalf("the bound user is not on the active connection with local provenance: %v", err)
	}
	if got := strings.TrimSpace(created.Body.String()); got != `{"customRoleId":null,"role":"auditor","roleSource":"local","userId":"`+userID+`"}` {
		t.Fatalf("created body = %s", got)
	}
	if strings.Contains(created.Body.String(), "route-subject") || strings.Contains(created.Header().Get("Cache-Control"), "public") {
		t.Fatal("the response echoes the subject or is cacheable")
	}
	if count(`SELECT count(*) FROM sessions WHERE user_id = $1`, userID) != 0 {
		t.Fatal("the assignment minted a session")
	}
	if count(`SELECT count(*) FROM audit_events WHERE event_type = 'user.preassigned' AND actor_user_id = $1 AND subject_id = $2 AND data::text NOT LIKE '%route-subject%'`, ownerID, userID) != 1 {
		t.Fatal("the assignment audit fact is missing or names the subject")
	}

	if repeat := post(&owner, assign, ""); repeat.Code != http.StatusOK || !strings.Contains(repeat.Body.String(), userID) {
		t.Fatalf("identical repeat = %d %q, want 200 and the existing user", repeat.Code, repeat.Body.String())
	}
	if conflict := post(&owner, `{"scope":{"kind":"fleet"},"subject":"route-subject","role":"operator"}`, ""); conflict.Code != http.StatusConflict || !strings.Contains(conflict.Body.String(), "access-lifecycle-conflict") {
		t.Fatalf("conflicting role = %d %q, want 409", conflict.Code, conflict.Body.String())
	}
	if count(`SELECT count(*) FROM users`) != users+1 || count(`SELECT count(*) FROM audit_events WHERE event_type = 'user.preassigned'`) != 1 {
		t.Fatal("a repeat or conflicting assignment wrote state")
	}
	if _, err := pool.Exec(ctx, `UPDATE users SET state = 'disabled', disabled_at = clock_timestamp() WHERE id = $1`, userID); err != nil {
		t.Fatal(err)
	}
	if disabled := post(&owner, assign, ""); disabled.Code != http.StatusConflict {
		t.Fatalf("a disabled subject = %d, want 409", disabled.Code)
	}

	const email = "route.pending@fixture.example.test"
	const assignEmail = `{"scope":{"kind":"fleet"},"email":"` + email + `","role":"operator"}`
	if pending := post(&owner, assignEmail, ""); pending.Code != http.StatusCreated || strings.Contains(pending.Body.String(), email) {
		t.Fatalf("email assignment = %d, want 201 without echoing the address", pending.Code)
	}
	for _, body := range []string{
		`{"scope":{"kind":"fleet"},"email":"` + email + `","subject":"other","role":"operator"}`,
		`{"scope":{"kind":"fleet"},"email":"` + email + `","email":"other@fixture.example.test","role":"operator"}`,
		`{"scope":{"kind":"fleet"},"email":"` + email + `","role":"owner"}`,
		`{"scope":{"kind":"fleet"},"email":"not an address","role":"operator"}`,
	} {
		if refused := post(&owner, body, ""); refused.Code != http.StatusBadRequest {
			t.Fatalf("invalid email selector or role = %d, want 400", refused.Code)
		}
	}
}

//go:build brewmdm_ade_fixture

package enrol

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/machineinfo"
	"github.com/m7kni/brewmdm-control-plane/internal/oidc"
)

// The external provider supplies a different identity for each test code.
// The real handler binds the browser and issues through the real bridge.
type browserProvider struct {
	pool        *pgxpool.Pool
	persons     map[string]oidc.EnrolmentIdentity
	completions *atomic.Int32
}

func (p browserProvider) Begin(_ context.Context, id uuid.UUID) (oidc.AuthorizationRequest, error) {
	return oidc.AuthorizationRequest{URL: "https://issuer.example.test/start?state=s-" + id.String(), BrowserCorrelation: "b-" + id.String()}, nil
}
func (p browserProvider) MatchesLegacyCallback(_ context.Context, id uuid.UUID, state, browser string) bool {
	return state == "s-"+id.String() && browser == "b-"+id.String()
}
func (p browserProvider) Complete(r *http.Request, id uuid.UUID, browser string, settle func(pgx.Tx, oidc.EnrolmentIdentity) error) error {
	p.completions.Add(1)
	q := r.URL.Query()
	person, ok := p.persons[q.Get("code")]
	if !ok || !p.MatchesLegacyCallback(r.Context(), id, q.Get("state"), browser) {
		return ErrIdentityRefused
	}
	return pgx.BeginFunc(r.Context(), p.pool, func(tx pgx.Tx) error { return settle(tx, person) })
}

type adeTestBrowser struct {
	f        *platformSSOFixture
	handler  *adeHTTPHandler
	web      http.Handler
	raw      []byte
	provider browserProvider
}

func newADETestBrowser(t *testing.T) *adeTestBrowser {
	t.Helper()
	t.Setenv(machineinfo.FixtureClockVariable, "")
	verifier, sign := platformSSOMachineInfo(t)
	raw := sign(platformSSOCapable)
	f := newPlatformSSOFixture(t, verifier, raw)
	configureWebProfile(t, f)
	provider := browserProvider{completions: new(atomic.Int32), pool: f.pool, persons: map[string]oidc.EnrolmentIdentity{}}
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := f.h.MigrationPool().Exec(f.ctx, query, args...); err != nil {
			t.Fatal(err)
		}
	}
	connection := uuid.New()
	exec("INSERT INTO oidc_connections (id,issuer,client_id,client_secret_reference,client_secret_version_locator,token_endpoint_auth_method,redirect_uri,discovery_document_uri,discovery_document_digest,authorization_endpoint,token_endpoint,jwks_uri,config_revision,config_digest) VALUES ($1,'https://issuer.example.test','client','secret://oidc/test','version/1','client_secret_basic','https://console.example.test/callback','https://issuer.example.test/discovery',sha256('d'),'https://issuer.example.test/authorize','https://issuer.example.test/token','https://issuer.example.test/jwks',1,sha256('c'))", connection)
	for _, subject := range []string{"one", "two"} {
		user, identity := uuid.New(), uuid.New()
		exec("INSERT INTO users(id,role,state) VALUES ($1,NULL,'active')", user)
		exec("INSERT INTO oidc_identities(id,connection_id,issuer,subject,user_id) VALUES ($1,$2,'https://issuer.example.test',$4,$3)", identity, connection, user, subject)

		provider.persons[subject] = oidc.EnrolmentIdentity{UserID: user, IdentityID: identity, AuthorityDigest: sha256.Sum256([]byte(subject))}
	}
	handler, err := NewADEHTTPHandler(ADEHTTPConfig{Pool: f.pool, Core: f.core, Preparation: f.prep, Verifier: f.v, Manager: f.manager, Topic: "com.apple.mgmt.fixture-topic", Profile: f.config, Signer: f.signer, Minimum: f.minimum})
	if err != nil {
		t.Fatal(err)
	}
	host := f.config.ServerURL.Host
	web := adeWebRoutes(handler, host, provider)
	return &adeTestBrowser{f, handler.(*adeHTTPHandler), web, raw, provider}
}
func (b *adeTestBrowser) start(t *testing.T, cookies ...*http.Cookie) (string, *http.Cookie) {
	t.Helper()
	f, host, web, raw := b.f, b.f.config.ServerURL.Host, b.web, b.raw
	r := httptest.NewRequestWithContext(f.ctx, http.MethodGet, "https://"+host+ADEWebPath, nil)
	r.Header.Set("X-Apple-Aspen-Deviceinfo", base64.StdEncoding.EncodeToString(raw))
	for _, c := range cookies {
		r.AddCookie(c)
	}
	w := httptest.NewRecorder()
	web.ServeHTTP(w, r)
	u, e := url.Parse(w.Header().Get("Location"))
	response := w.Result()
	got := response.Cookies()
	if err := response.Body.Close(); err != nil {
		t.Fatal(err)
	}
	if w.Code != http.StatusSeeOther || e != nil || len(got) != 1 || !got[0].HttpOnly || !got[0].Secure {
		t.Fatalf("browser start returned %d, cookies=%d", w.Code, len(got))
	}
	return u.Query().Get("state"), got[0]
}
func (b *adeTestBrowser) finish(state, person string, cookies ...*http.Cookie) *httptest.ResponseRecorder {
	f, host, web := b.f, b.f.config.ServerURL.Host, b.web
	request := httptest.NewRequestWithContext(f.ctx, http.MethodGet, "https://"+host+oidc.ADECallbackPath+"?state="+state+"&code="+person, nil)
	for _, c := range cookies {
		request.AddCookie(c)
	}
	w := httptest.NewRecorder()
	web.ServeHTTP(w, request)
	return w
}

func TestADEEnrolFixtureWebBrowsers(t *testing.T) {
	for _, race := range []bool{false, true} {
		name := "lost_page"
		if race {
			name = "two_people"
		}
		t.Run(name, func(t *testing.T) {
			b := newADETestBrowser(t)
			f, provider := b.f, b.provider
			var cookies []*http.Cookie
			var states []string
			for range 2 {
				state, cookie := b.start(t, cookies...)
				states = append(states, state)
				cookies = append(cookies, cookie)
			}
			if states[0] == states[1] || cookies[0].Name == cookies[1].Name {
				t.Fatal("second tab replaced browser proof")
			}
			var count int
			if err := f.pool.QueryRow(f.ctx, "SELECT count(*) FROM mdm_ade_sign_in_attempts WHERE state='started' AND machineinfo_cms IS NOT NULL AND browser_binding_sha256 IS NOT NULL").Scan(&count); err != nil || count != 2 {
				t.Fatalf("waiting attempts %d %v", count, err)
			}
			finish := func(i int, cookies []*http.Cookie) *httptest.ResponseRecorder {
				return b.finish(states[i], []string{"one", "two"}[i], cookies...)
			}
			if w := finish(0, cookies[1:]); w.Code != 403 || !strings.Contains(w.Body.String(), "browser") {
				t.Fatalf("wrong cookie: %d", w.Code)
			}
			var first, second *httptest.ResponseRecorder
			if race {
				done := make(chan *httptest.ResponseRecorder, 1)
				go func() { done <- finish(0, cookies) }()
				second = finish(1, cookies)
				first = <-done
			} else {
				second = finish(1, cookies[1:])
				first = finish(0, cookies[:1])
			}
			winner, other := second, first
			person := "two"
			if race && first.Code == 200 {
				winner, other = first, second
				person = "one"
			}
			if winner.Code != 200 || winner.Header().Get("Content-Type") != "application/x-apple-aspen-config" || winner.Body.Len() == 0 || other.Code != 403 || !strings.Contains(other.Body.String(), "Another sign-in") {
				t.Fatalf("profile status %d, other status %d, clear answer %t", winner.Code, other.Code, strings.Contains(other.Body.String(), "Another sign-in"))
			}
			var correct bool
			err := f.pool.QueryRow(f.ctx, `SELECT count(*) FILTER(WHERE state='issued' AND user_id=$1)=1
 AND count(*) FILTER(WHERE state='abandoned' AND closed_reason='another-issued')=1
 AND bool_and(machineinfo_cms IS NULL AND browser_binding_sha256 IS NULL)
 AND (SELECT count(*)=1 FROM mdm_ade_enrolment_bridges)
 FROM mdm_ade_sign_in_attempts`, provider.persons[person].UserID).Scan(&correct)
			if err != nil || !correct {
				t.Fatalf("expected one bridge and matching person with peer settled: %v", err)
			}
		})
	}
}

func TestADEEnrolFixtureWebLegacyCookie(t *testing.T) {
	b := newADETestBrowser(t)
	state, c := b.start(t)
	c.Name = adeWebCookie
	w := b.finish(state, "one", c)
	if w.Code != http.StatusOK || w.Header().Get("Content-Type") != "application/x-apple-aspen-config" || !strings.Contains(w.Header().Get("Set-Cookie"), adeWebCookie+"=;") {
		t.Fatalf("legacy callback returned %d without completing the original browser", w.Code)
	}
}

func TestADEEnrolFixtureWebOtherLegacyCallback(t *testing.T) {
	b := newADETestBrowser(t)
	state, c := b.start(t)
	c.Name = adeWebCookie
	other, _ := b.start(t)
	w := b.finish(other, "two", c)
	if w.Code != http.StatusForbidden || w.Header().Get("Set-Cookie") != "" || !strings.Contains(w.Body.String(), "browser") {
		t.Fatalf("unrelated callback returned %d and disturbed the legacy browser", w.Code)
	}
	if w = b.finish(state, "one", c); w.Code != http.StatusOK {
		t.Fatalf("original sign-in returned %d", w.Code)
	}
}

func TestADEEnrolFixtureWebLateFailure(t *testing.T) {
	b := newADETestBrowser(t)
	b.start(t)
	f, user := b.f, b.provider.persons["one"]
	var id uuid.UUID
	if err := f.pool.QueryRow(f.ctx, `UPDATE mdm_ade_sign_in_attempts SET state='authenticated',
 authenticated_at=clock_timestamp(),user_id=$1,oidc_identity_id=$2,authority_digest=$3,
 browser_binding_sha256=NULL WHERE state='started' RETURNING id`, user.UserID, user.IdentityID, user.AuthorityDigest[:]).Scan(&id); err != nil {
		t.Fatal(err)
	}
	// A duplicate callback passed its first read before the other one authenticated.
	for _, reason := range []string{"provider-cancelled", "verification-failed"} {
		if err := b.handler.settleWebFailure(f.ctx, id, reason); err != nil {
			t.Fatal(err)
		}
		var intact bool
		if err := f.pool.QueryRow(f.ctx, `SELECT state='authenticated' AND machineinfo_cms IS NOT NULL AND user_id=$2
 FROM mdm_ade_sign_in_attempts WHERE id=$1`, id, user.UserID).Scan(&intact); err != nil || !intact {
			t.Fatalf("%s ended authenticated sign-in: %v", reason, err)
		}
	}
}

func TestADEEnrolFixtureWebLostDownload(t *testing.T) {
	b := newADETestBrowser(t)
	state, c := b.start(t)
	if w := b.finish(state, "one", c); w.Code != http.StatusOK {
		t.Fatalf("first issuance returned %d", w.Code)
	}
	var deadline time.Time
	if err := b.f.pool.QueryRow(b.f.ctx, "SELECT pending_deadline FROM mdm_ade_profile_provenance").Scan(&deadline); err != nil {
		t.Fatal(err)
	}
	retry, second := b.start(t)
	for _, w := range []*httptest.ResponseRecorder{b.finish(retry, "one", second), b.finish(state, "one", c)} {
		if w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), deadline.UTC().Add(time.Second-time.Nanosecond).Format("2006-01-02 15:04:05 UTC")) || !strings.Contains(w.Body.String(), "administrator") {
			t.Errorf("lost download returned %d with no reservation deadline or administrator guidance: %q", w.Code, w.Body.String())
		}
	}
	var unchanged bool
	if err := b.f.pool.QueryRow(b.f.ctx, "SELECT count(*)=1 AND min(pending_deadline)=$1 FROM mdm_ade_profile_provenance", deadline).Scan(&unchanged); err != nil || !unchanged {
		t.Fatalf("reservation changed on retry: %v", err)
	}
}

func TestADEEnrolFixtureWebPublicationRetryBound(t *testing.T) {
	for _, failures := range []int64{1, 2} {
		t.Run(fmt.Sprintf("failures_%d", failures), func(t *testing.T) {
			b := newADETestBrowser(t)
			state, c := b.start(t)
			pool := b.f.h.MigrationPool()
			if _, err := pool.Exec(b.f.ctx, fmt.Sprintf(`CREATE SEQUENCE publication_counter;
 GRANT USAGE ON SEQUENCE publication_counter TO brewmdm_app;
 CREATE FUNCTION interrupt_publication() RETURNS trigger LANGUAGE plpgsql AS $$
 BEGIN
 IF nextval('publication_counter')<=%d THEN
 RAISE EXCEPTION 'interrupted' USING ERRCODE='40001';
 END IF;
 RETURN NEW;
 END;$$;
 CREATE TRIGGER interrupt_publication AFTER UPDATE ON mdm_ade_sign_in_attempts FOR EACH ROW
 WHEN (NEW.state='issued') EXECUTE FUNCTION interrupt_publication()`, failures)); err != nil {
				t.Fatal(err)
			}
			w := b.finish(state, "one", c)
			var attempts, bridges int64
			if err := pool.QueryRow(b.f.ctx, `SELECT last_value,(SELECT count(*) FROM mdm_ade_enrolment_bridges) FROM publication_counter`).Scan(&attempts, &bridges); err != nil {
				t.Fatal(err)
			}
			want := http.StatusOK
			if failures == 2 {
				want = http.StatusForbidden
			}
			if w.Code != want || b.provider.completions.Load() != 1 || attempts != 2 || bridges != 2-failures {
				t.Fatalf("publication returned %d with %d exchanges, %d attempts and %d bridges", w.Code, b.provider.completions.Load(), attempts, bridges)
			}
		})
	}
}

func TestADEEnrolFixtureWebPublicationDeadlock(t *testing.T) {
	b := newADETestBrowser(t)
	state, c := b.start(t)
	_, other := b.start(t)
	f := b.f
	// A 315 server takes the sibling row first. Give it a long detector
	// timeout so the web publication, not this competing session, is aborted.
	old, err := f.h.AdminPool().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = old.Rollback(f.ctx) }()
	if _, err := old.Exec(f.ctx, "SET LOCAL deadlock_timeout='5min'"); err != nil {
		t.Fatal(err)
	}
	var key int64
	if err := old.QueryRow(f.ctx, `SELECT hashtextextended('brewmdm.ade.browser/' || server_id || '/' || serial_number,0)
 FROM mdm_ade_sign_in_attempts WHERE id=$1 FOR UPDATE`, strings.SplitN(other.Value, ".", 2)[0]).Scan(&key); err != nil {
		t.Fatal(err)
	}
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() { done <- b.finish(state, "one", c) }()
	tick := time.NewTicker(10 * time.Millisecond)
	defer tick.Stop()
	for {
		var waiting bool
		if err := old.QueryRow(f.ctx, `SELECT EXISTS(SELECT FROM pg_locks l WHERE locktype='advisory'
 AND granted AND pg_backend_pid()=ANY(pg_blocking_pids(l.pid)))`).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting {
			break
		}
		select {
		case w := <-done:
			t.Fatalf("publication returned %d before taking the serial lock", w.Code)
		case <-f.ctx.Done():
			t.Fatal(f.ctx.Err())
		case <-tick.C:
		}
	}
	if _, err := old.Exec(f.ctx, "SELECT pg_advisory_xact_lock($1)", key); err != nil {
		t.Fatal(err)
	}
	if err := old.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	w := <-done
	var exact bool
	if err := f.pool.QueryRow(f.ctx, `SELECT count(*) FILTER (WHERE state='issued')=1 AND count(*) FILTER (WHERE closed_reason='another-issued')=1
 AND (SELECT count(*)=1 FROM mdm_ade_enrolment_bridges) FROM mdm_ade_sign_in_attempts`).Scan(&exact); err != nil {
		t.Fatal(err)
	}
	if w.Code != http.StatusOK || b.provider.completions.Load() != 1 || !exact {
		t.Fatalf("publication returned %d with %d exchanges, one winner %t", w.Code, b.provider.completions.Load(), exact)
	}
}

func TestADEEnrolFixtureWebBridgeRetry(t *testing.T) {
	for _, tc := range []struct {
		stage, code string
		failures    int
	}{
		{"begin", "40001", 1},
		{"record", "40P01", 1},
		{"recheck", "40001", 1},
		{"record", "40001", 2},
		{"record", "23514", 1},
		{"publish", "23514", 1},
	} {
		t.Run(tc.stage+"_"+tc.code, func(t *testing.T) {
			b := newADETestBrowser(t)
			state, c := b.start(t)
			pool := b.f.h.MigrationPool()
			// A sequence survives rollback. The empty retirement view injects an
			// error on the reservation read or on the final combined lineage read.
			trigger := `CREATE TRIGGER interrupt_bridge BEFORE INSERT ON mdm_ade_profile_provenance FOR EACH ROW EXECUTE FUNCTION interrupt_bridge();`
			if tc.stage == "publish" {
				// Publication returns the database error to the HTTP layer.
				// The bridge failures deliberately reduce it before then.
				trigger = `CREATE TRIGGER interrupt_bridge BEFORE UPDATE ON mdm_ade_sign_in_attempts
					FOR EACH ROW WHEN (NEW.state='issued') EXECUTE FUNCTION interrupt_bridge();`
			}
			fault := `CREATE FUNCTION interrupt_bridge() RETURNS trigger LANGUAGE plpgsql AS $$
   BEGIN
    IF nextval('bridge_counter')<=%d THEN
     RAISE EXCEPTION 'private bridge detail' USING ERRCODE='%s';
    END IF;
    RETURN NEW;
   END;$$;` + trigger
			if tc.stage == "begin" || tc.stage == "recheck" {
				fault = `ALTER TABLE mdm_retired_device_channels RENAME TO original_retired_channels;
    CREATE FUNCTION retired_channels() RETURNS SETOF text LANGUAGE plpgsql AS $$
    BEGIN
     IF (position('mdm_retired_profile_lineages' in current_query())>0)=` + fmt.Sprint(tc.stage == "recheck") + ` THEN
      IF nextval('bridge_counter')<=%d THEN
       RAISE EXCEPTION 'private bridge detail' USING ERRCODE='%s';
      END IF;
     END IF;
     RETURN;
    END;$$;
    CREATE VIEW mdm_retired_device_channels AS SELECT retired_channels() AS device_channel_id;
    GRANT SELECT ON mdm_retired_device_channels TO brewmdm_app;`
			}
			if _, err := pool.Exec(b.f.ctx, `CREATE SEQUENCE bridge_counter;
   GRANT USAGE ON SEQUENCE bridge_counter TO brewmdm_app;`+fmt.Sprintf(fault, tc.failures, tc.code)); err != nil {
				t.Fatal(err)
			}
			w := b.finish(state, "one", c)
			var attempts, bridges int
			if err := pool.QueryRow(b.f.ctx, `SELECT last_value,(SELECT count(*) FROM mdm_ade_enrolment_bridges) FROM bridge_counter`).Scan(&attempts, &bridges); err != nil {
				t.Fatal(err)
			}
			wantCalls, wantStatus, wantBridges := 2, http.StatusOK, 1
			if tc.code == "23514" {
				wantCalls = 1
			}
			if tc.failures == wantCalls {
				wantStatus, wantBridges = http.StatusForbidden, 0
			}
			if attempts != wantCalls || w.Code != wantStatus || bridges != wantBridges || b.provider.completions.Load() != 1 {
				t.Fatalf("got %d attempts, status %d, %d bridges, %d exchanges", attempts, w.Code, bridges, b.provider.completions.Load())
			}
			if strings.Contains(w.Body.String(), "private bridge detail") {
				t.Fatal("ADE reply exposed database detail")
			}
		})
	}
}

func TestADEEnrolFixtureWebRetryRefusesAnAttemptThatExpiredBetweenTries(t *testing.T) {
	b := newADETestBrowser(t)
	state, cookie := b.start(t)
	attempt, _, _ := strings.Cut(cookie.Value, ".")
	pool := b.f.h.MigrationPool()
	ctx := b.f.ctx
	if _, err := pool.Exec(ctx, `CREATE SEQUENCE bridge_counter;
		GRANT USAGE ON SEQUENCE bridge_counter TO brewmdm_app;
		CREATE FUNCTION interrupt_first_bridge() RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN
			IF nextval('bridge_counter')=1 THEN
				RAISE EXCEPTION 'fixture rollback' USING ERRCODE='40001';
			END IF;
			RETURN NEW;
		END;$$;
		CREATE TRIGGER interrupt_first_bridge BEFORE INSERT ON mdm_ade_profile_provenance
			FOR EACH ROW EXECUTE FUNCTION interrupt_first_bridge();`); err != nil {
		t.Fatal(err)
	}
	expired := false
	// The second session ends the attempt once the first try has released
	// its locks, before the same request starts its second try.
	b.f.queries.armAfter("INSERT INTO mdm_ade_profile_provenance", func() {
		b.f.queries.armAfter("rollback", func() {
			// Only the fixture's timestamp moves. The serving connection
			// keeps every transition guard enabled for both attempts.
			err := pgx.BeginFunc(ctx, b.f.h.AdminPool(), func(tx pgx.Tx) error {
				if _, err := tx.Exec(ctx, "SET LOCAL session_replication_role = replica"); err != nil {
					return err
				}
				tag, err := tx.Exec(ctx, `UPDATE mdm_ade_sign_in_attempts SET expires_at=clock_timestamp()
					WHERE id=$1 AND state='authenticated'`, attempt)
				expired = err == nil && tag.RowsAffected() == 1
				return err
			})
			if err != nil || !expired {
				t.Errorf("expire the authenticated attempt between tries: %v", err)
			}
		})
	})
	w := b.finish(state, "one", cookie)
	var tries, profiles int
	if err := pool.QueryRow(ctx, `SELECT last_value,
		(SELECT count(*) FROM mdm_ade_enrolment_bridges) +
		(SELECT count(*) FROM mdm_issued_profile_rights) +
		(SELECT count(*) FROM mdm_scep_challenges)
		FROM bridge_counter`).Scan(&tries, &profiles); err != nil {
		t.Fatal(err)
	}
	if !expired || tries != 2 || profiles != 0 || w.Code != http.StatusForbidden || b.provider.completions.Load() != 1 {
		t.Fatalf("expired=%t, tries=%d, issuance rows=%d, status=%d, provider exchanges=%d", expired, tries, profiles, w.Code, b.provider.completions.Load())
	}
}

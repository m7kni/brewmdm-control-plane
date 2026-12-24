//go:build brewmdm_ade_fixture

package enrol

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/machineinfo"
	"github.com/m7kni/brewmdm-control-plane/internal/oidc"
)

func adeWebStartFixture(t *testing.T) (*platformSSOFixture, func(*testing.T) *httptest.ResponseRecorder) {
	t.Helper()
	t.Setenv(machineinfo.FixtureClockVariable, "")
	verifier, sign := platformSSOMachineInfo(t)
	raw := sign(`<key>MDM_CAN_REQUEST_SOFTWARE_UPDATE</key><true/><key>SOFTWARE_UPDATE_DEVICE_ID</key><string>J274AP</string>`)
	f := newPlatformSSOFixture(t, verifier, raw)
	configureWebProfile(t, f)
	host := f.config.ServerURL.Host
	origin := "https://" + host
	minimum, err := NewADEMinimumOS(f.pool, f.prep, f.v, "27.0.1")
	if err != nil {
		t.Fatal(err)
	}
	handler, err := NewADEHTTPHandler(ADEHTTPConfig{Pool: f.pool, Core: f.core, Preparation: f.prep, Verifier: f.v, Manager: f.manager, Profile: f.config, Signer: f.signer, Minimum: minimum})
	if err != nil {
		t.Fatal(err)
	}
	web := ADEWebHandler(handler, oidc.ADEProvider{Host: host})
	start := func(t *testing.T) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequestWithContext(f.ctx, http.MethodGet, origin+ADEWebPath, nil)
		r.Header.Set("X-Apple-Aspen-Deviceinfo", base64.StdEncoding.EncodeToString(raw))
		w := httptest.NewRecorder()
		web.ServeHTTP(w, r)
		if w.Header().Get("Location") != "" || w.Header().Get("Set-Cookie") != "" {
			t.Fatal("minimum OS refusal started an OIDC exchange")
		}
		return w
	}
	return f, start
}

func TestADEEnrolFixtureWebWaitingAttempt(t *testing.T) {
	f, start := adeWebStartFixture(t)
	// Use the real start to obtain the verified serial and profile. The
	// missing catalogue settles this first attempt without an OIDC provider.
	if w := start(t); w.Code != http.StatusServiceUnavailable {
		t.Fatalf("initial start = %d, want 503", w.Code)
	}
	for _, tc := range []struct {
		name       string
		expired    bool
		wantStatus int
		wantState  string
	}{
		{"restart after expiry", true, http.StatusServiceUnavailable, "abandoned"},
		{"browser still waiting", false, http.StatusServiceUnavailable, "started"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var id uuid.UUID
			if err := f.pool.QueryRow(f.ctx, `INSERT INTO mdm_ade_sign_in_attempts
				(id,server_id,serial_number,claimed_udid,profile_uuid,machineinfo_sha256,machineinfo_cms,browser_binding_sha256,state,started_at,expires_at)
				SELECT gen_random_uuid(),server_id,serial_number,claimed_udid,profile_uuid,machineinfo_sha256,'fixture',sha256('waiting'),'started',
					now()-interval '10 minutes',now()+CASE WHEN $1 THEN interval '-1 minute' ELSE interval '5 minutes' END
				FROM mdm_ade_sign_in_attempts ORDER BY started_at DESC LIMIT 1 RETURNING id`, tc.expired).Scan(&id); err != nil {
				t.Fatal(err)
			}
			w := start(t)
			var state string
			var intact, cleared bool
			if err := f.pool.QueryRow(f.ctx, `SELECT state, (machineinfo_cms='fixture' AND browser_binding_sha256=sha256('waiting')) IS TRUE,
				machineinfo_cms IS NULL AND browser_binding_sha256 IS NULL FROM mdm_ade_sign_in_attempts WHERE id=$1`, id).Scan(&state, &intact, &cleared); err != nil {
				t.Fatal(err)
			}
			if w.Code != tc.wantStatus || state != tc.wantState || intact == tc.expired || cleared != tc.expired {
				t.Fatalf("start returned %d, original attempt %s (intact=%t, cleared=%t), want %d and %s", w.Code, state, intact, cleared, tc.wantStatus, tc.wantState)
			}
		})
	}
}

func TestADEEnrolFixtureWebMinimumOSResponses(t *testing.T) {
	f, start := adeWebStartFixture(t)
	assertAttempt := func(t *testing.T, wantState, wantReason string) {
		t.Helper()
		var state, reason string
		var cleared bool
		err := f.pool.QueryRow(f.ctx, `SELECT state,coalesce(failure_reason,''),machineinfo_cms IS NULL AND browser_binding_sha256 IS NULL
 FROM mdm_ade_sign_in_attempts ORDER BY started_at DESC LIMIT 1`).Scan(&state, &reason, &cleared)
		if err != nil || state != wantState || reason != wantReason || !cleared {
			t.Fatalf("attempt state=%q reason=%q cleared=%t err=%v, want %q/%q with transient material cleared", state, reason, cleared, err, wantState, wantReason)
		}
	}
	t.Run("catalogue-unavailable", func(t *testing.T) {
		w := start(t)
		if w.Code != http.StatusServiceUnavailable || !strings.Contains(w.Body.String(), "try again") {
			t.Fatalf("catalogue outage = %d %q, want a retry message", w.Code, w.Body.String())
		}
		assertAttempt(t, "abandoned", "")
	})
	seedADEMinimumCatalogue(f.ctx, t, f.pool)
	t.Run("update-required", func(t *testing.T) {
		w := start(t)
		var body struct {
			Code    string `json:"code"`
			Details struct {
				Version string `json:"OSVersion"`
			} `json:"details"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil || w.Code != http.StatusForbidden || w.Header().Get("Content-Type") != "application/json" || body.Code != "com.apple.softwareupdate.required" || body.Details.Version != "27.0.1" {
			t.Fatalf("update response = %d %q %q, want 403 JSON naming 27.0.1", w.Code, w.Header().Get("Content-Type"), w.Body.String())
		}
		assertAttempt(t, "failed", "minimum-os-unmet")
	})
	// A repeated description must not end the attempt of a person who has
	// signed in and not yet received the profile.
	t.Run("replay-keeps-signed-in-attempt", func(t *testing.T) {
		const id = "6f1f5a1e-2c3d-4e5f-8a9b-0c1d2e3f4a5b"
		connection, user, identity := uuid.New(), uuid.New(), uuid.New()
		for _, statement := range []struct {
			query string
			args  []any
		}{
			{"INSERT INTO oidc_connections (id,issuer,client_id,client_secret_reference,client_secret_version_locator,token_endpoint_auth_method,redirect_uri,discovery_document_uri,discovery_document_digest,authorization_endpoint,token_endpoint,jwks_uri,config_revision,config_digest) VALUES ($1,'https://issuer.example.test','client','secret://oidc/test','version/1','client_secret_basic','https://console.example.test/callback','https://issuer.example.test/discovery',sha256('d'),'https://issuer.example.test/authorize','https://issuer.example.test/token','https://issuer.example.test/jwks',1,sha256('c'))", []any{connection}},
			{"INSERT INTO users(id,role,state) VALUES ($1,NULL,'active')", []any{user}},
			{"INSERT INTO oidc_identities(id,connection_id,issuer,subject,user_id) VALUES ($1,$2,'https://issuer.example.test','person',$3)", []any{identity, connection, user}},
			{`INSERT INTO mdm_ade_sign_in_attempts(id,server_id,serial_number,claimed_udid,profile_uuid,machineinfo_sha256,machineinfo_cms,state,user_id,oidc_identity_id,authority_digest,started_at,expires_at,authenticated_at)
 SELECT $1,server_id,serial_number,claimed_udid,profile_uuid,machineinfo_sha256,'cms','authenticated',$2,$3,sha256('proof'),clock_timestamp(),clock_timestamp()+interval '10 minutes',clock_timestamp()
 FROM mdm_ade_sign_in_attempts ORDER BY started_at DESC LIMIT 1`, []any{id, user, identity}},
		} {
			if _, err := f.h.MigrationPool().Exec(f.ctx, statement.query, statement.args...); err != nil {
				t.Fatal(err)
			}
		}
		if w := start(t); w.Code != http.StatusForbidden || w.Header().Get("Content-Type") != "application/json" {
			t.Fatalf("start over a signed-in attempt = %d, want the update response", w.Code)
		}
		// Five more browsers arrive via another node. The oldest
		// signed-in person must survive. Evict only the oldest waiter.
		var oldest uuid.UUID
		for range 5 {
			var attempt uuid.UUID
			if err := f.pool.QueryRow(f.ctx, `INSERT INTO mdm_ade_sign_in_attempts
                (id,server_id,serial_number,claimed_udid,profile_uuid,machineinfo_sha256,machineinfo_cms,browser_binding_sha256,state,started_at,expires_at)
                SELECT gen_random_uuid(),server_id,serial_number,claimed_udid,profile_uuid,machineinfo_sha256,'cms',sha256(gen_random_uuid()::text::bytea),
                'started',clock_timestamp(),clock_timestamp()+interval '10 minutes' FROM mdm_ade_sign_in_attempts WHERE id=$1 RETURNING id`, id).Scan(&attempt); err != nil {
				t.Fatal(err)
			}
			if oldest == uuid.Nil {
				oldest = attempt
			}
		}
		var correct bool
		if err := f.pool.QueryRow(f.ctx, `SELECT count(*) FILTER(WHERE state='started')=4 AND count(*) FILTER(WHERE state='authenticated')=1
        AND count(*) FILTER(WHERE id=$1 AND closed_reason='newer-start' AND browser_binding_sha256 IS NULL AND machineinfo_cms IS NULL)=1 FROM mdm_ade_sign_in_attempts`, oldest).Scan(&correct); err != nil || !correct {
			t.Fatalf("wrong eviction or cap: %v", err)
		}
		var state string
		if err := f.pool.QueryRow(f.ctx, `SELECT state FROM mdm_ade_sign_in_attempts WHERE id=$1`, id).Scan(&state); err != nil || state != "authenticated" {
			t.Fatalf("signed-in attempt after a replayed start = %q (%v), want authenticated", state, err)
		}
	})
	// Three starts have been made. One serial number gets five a minute.
	t.Run("serial-throttle", func(t *testing.T) {
		for range 2 {
			start(t)
		}
		if w := start(t); w.Code != http.StatusTooManyRequests || w.Header().Get("Retry-After") == "" {
			t.Fatalf("sixth start = %d, Retry-After %q; want 429", w.Code, w.Header().Get("Retry-After"))
		}
	})
	assertNoIssuerRows(t, f.issuerFixture)
}

func configureWebProfile(t *testing.T, f *platformSSOFixture) {
	t.Helper()
	host := f.config.ServerURL.Host
	origin := "https://" + host
	_, err := f.h.MigrationPool().Exec(f.ctx, `WITH editor AS (INSERT INTO users(role,state) VALUES(NULL,'active') RETURNING id),
 profile AS (UPDATE mdm_ade_profiles SET definition=definition||jsonb_build_object('configuration_web_url',$1::text) WHERE server_id='server' AND profile_uuid='profile' RETURNING server_id,profile_uuid)
 INSERT INTO mdm_ade_sign_in_policies(server_id,profile_uuid,prefill_primary_account,lock_primary_account,revision,updated_by,updated_at)
 SELECT server_id,profile_uuid,false,false,1,editor.id,now() FROM profile CROSS JOIN editor`, origin+ADEWebPath)
	if err != nil {
		t.Fatal(err)
	}
}

func TestADEEnrolFixtureWebRetryDeadlock(t *testing.T) {
	for _, tc := range []struct {
		name, code     string
		failures, want int64
	}{
		{"once", "40P01", 1, 2}, {"twice", "40P01", 2, 2}, {"serialization", "40001", 1, 2}, {"other", "23514", 1, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, start := adeWebStartFixture(t)
			// Sequence increments survive rollback. The fixture refuses at the
			// minimum OS check after a successful start and marks it interrupted.
			pool := f.h.MigrationPool()
			if _, err := pool.Exec(f.ctx, `CREATE SEQUENCE start_counter;
 GRANT USAGE ON SEQUENCE start_counter TO brewmdm_app;
 CREATE FUNCTION interrupt_start() RETURNS trigger LANGUAGE plpgsql AS $$
 BEGIN
 IF nextval('start_counter')<=TG_ARGV[0]::integer THEN
 RAISE EXCEPTION 'interrupted' USING ERRCODE=TG_ARGV[1];
 END IF;
 RETURN NEW;
 END;$$;`); err != nil {
				t.Fatal(err)
			}
			if _, err := pool.Exec(f.ctx, fmt.Sprintf("CREATE TRIGGER interrupt_start BEFORE INSERT ON mdm_ade_sign_in_attempts FOR EACH ROW EXECUTE FUNCTION interrupt_start('%d','%s')", tc.failures, tc.code)); err != nil {
				t.Fatal(err)
			}
			w := start(t)
			var attempts, committed int64
			if err := pool.QueryRow(f.ctx, `SELECT last_value,(SELECT count(*) FROM mdm_ade_sign_in_attempts WHERE closed_reason='interrupted') FROM start_counter`).Scan(&attempts, &committed); err != nil {
				t.Fatal(err)
			}
			if w.Code != http.StatusServiceUnavailable || attempts != tc.want || committed != tc.want-tc.failures {
				t.Fatalf("status %d, attempts %d, committed %d", w.Code, attempts, committed)
			}
		})
	}
}

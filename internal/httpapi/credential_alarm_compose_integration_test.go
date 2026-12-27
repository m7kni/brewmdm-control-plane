package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/credentialalarm"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

// Synthetic sentinels the response must never carry; none is a credential.
const (
	credentialAlarmTopic  = "com.apple.mgmt.credential-alarm-topic-sentinel" // #nosec G101 -- synthetic leak sentinel, not a credential.
	credentialAlarmHint   = "credential-alarm-hint-sentinel@example.invalid" // #nosec G101 -- synthetic leak sentinel, not a credential.
	credentialAlarmServer = "credential-alarm-server-sentinel"               // #nosec G101 -- synthetic leak sentinel, not a credential.
)

// Through the application router against real storage: an Owner whose session
// is long past the 300 s freshness window still reads the alarms; only the
// latest claim at each credential's current expiry shows; a renewal clears its
// alarm; all fleet readers see presence/state; and nothing beyond kind, expiry, window and
// record time leaves the server.
func TestCredentialAlarmApplicationRouterServesStaleOwnerSessions(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	h := startLedgerSchemaHarness(t)
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := h.MigrationPool().Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	user, sid := uuid.New(), uuid.New()
	token := profileRemovalHTTPDigest("brewmdm.session-token/v1", bytes.Repeat([]byte{0x41}, 32))
	csrf := profileRemovalHTTPDigest("brewmdm.session-csrf/v1", bytes.Repeat([]byte{0x42}, 32))
	exec(`WITH person AS (INSERT INTO users(id,state) VALUES($1,'active') RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,'owner',false FROM person`, user)
	// Freshness lapsed ten minutes ago; the session itself is live.
	exec(`INSERT INTO sessions(id,user_id,scope,token_digest,csrf_digest,fresh_at,last_seen_at,idle_expires_at,absolute_expires_at) VALUES($1,$2,'general',$3,$4,clock_timestamp()-interval '10 minutes',clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp()+interval '1 hour')`, sid, user, token[:], csrf[:])
	testdb.SignIn(ctx, t, h.MigrationPool(), sid)
	limits, err := adminapi.LimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	service, err := credentialalarm.NewReadService(h.ApplicationPool())
	if err != nil {
		t.Fatal(err)
	}
	sessions := auth.NewStore(h.ApplicationPool())
	router, err := NewRouter(RouterConfig{ReleaseVersion: "credential-alarm-compose-proof", Ready: adeComposeReadiness{}, BrowserSessions: sessions, BrowserOrigin: "https://console.example.test",
		CredentialAlarms: &CredentialAlarmRoutesConfig{Sessions: sessions, Service: service, ExpectedOrigin: "https://console.example.test", Limits: limits}})
	if err != nil {
		t.Fatal(err)
	}
	specResponse := httptest.NewRecorder()
	router.ServeHTTP(specResponse, mdmDeviceRouteRequest(http.MethodGet, "/api/v1/openapi.json"))
	var document map[string]any
	if specResponse.Code != http.StatusOK || json.Unmarshal(specResponse.Body.Bytes(), &document) != nil {
		t.Fatal("invalid application OpenAPI")
	}
	read := func(edit func(*http.Request), status int) []map[string]any {
		t.Helper()
		request := mdmDeviceRouteRequest(http.MethodGet, credentialAlarmsPath)
		if edit != nil {
			edit(request)
		}
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		if response.Code != status {
			t.Fatalf("GET %s=%d want %d %s", credentialAlarmsPath, response.Code, status, response.Body)
		}
		body := response.Body.String()
		for _, forbidden := range []string{credentialAlarmTopic, credentialAlarmHint, credentialAlarmServer, "accountHint", "serverUUID", "serverName", "topic", "secret"} {
			if strings.Contains(body, forbidden) {
				t.Fatalf("response leaked %q: %s", forbidden, body)
			}
		}
		if status != http.StatusOK {
			return nil
		}
		if err := validateLayerResponse(t, document, credentialAlarmsPath, "get", "200", response.Body.Bytes()); err != nil {
			t.Fatalf("response violates the published OpenAPI schema: %v", err)
		}
		var out struct {
			AsOf   string           `json:"asOf"`
			Alarms []map[string]any `json:"alarms"`
		}
		if json.Unmarshal(response.Body.Bytes(), &out) != nil || out.AsOf == "" {
			t.Fatalf("invalid body %s", body)
		}
		for _, alarm := range out.Alarms {
			keys := make([]string, 0, len(alarm))
			for key := range alarm {
				keys = append(keys, key)
			}
			sort.Strings(keys)
			if strings.Join(keys, ",") != "expiresAt,kind,recordedAt,window" {
				t.Fatalf("alarm fields=%v", keys)
			}
		}
		return out.Alarms
	}

	if alarms := read(nil, http.StatusOK); len(alarms) != 0 {
		t.Fatalf("no claims read as %v", alarms)
	}
	day := 24 * time.Hour
	now := time.Now().UTC().Truncate(time.Microsecond)
	pushOld, pushCurrent := now.Add(-300*day), now.Add(20*day)
	adeCurrent := now.Add(3 * day)
	exec(`INSERT INTO mdm_instance_credentials(credential_kind,secret_reference,secret_version_locator,push_topic,expires_at,account_hint,updated_at) VALUES('push-certificate','test-only-reference','1',$1,$2,$3,clock_timestamp())`, credentialAlarmTopic, pushCurrent, credentialAlarmHint)
	custody := uuid.NewString()
	exec(`INSERT INTO mdm_ade_token_custody(custody_id,dek_generation,aad_version,nonce,ciphertext,tag) VALUES($1,1,1,decode(repeat('00',12),'hex'),decode('01','hex'),decode(repeat('00',16),'hex'))`, custody)
	exec(`INSERT INTO mdm_instance_credentials(credential_kind,secret_reference,secret_version_locator,expires_at,account_hint,server_uuid,server_name,updated_at) VALUES('ade-token','postgres:mdm-ade-token',$1,$2,$3,$4,$5,clock_timestamp())`, custody, adeCurrent, credentialAlarmHint, credentialAlarmServer, credentialAlarmServer)
	claim := func(kind string, expiry time.Time, window string, recorded time.Time) {
		t.Helper()
		exec(`INSERT INTO mdm_credential_expiry_alarms(id,credential_kind,expires_at,alarm_window,recorded_at) VALUES($1,$2,$3,$4,$5)`, uuid.New(), kind, expiry, window, recorded)
	}
	claim("push-certificate", pushOld, "expired", now.Add(-day))       // a renewed certificate's claim
	claim("push-certificate", pushCurrent, "60d", now.Add(-50*day))    // superseded window
	claim("push-certificate", pushCurrent, "30d", now.Add(-time.Hour)) // latest at current expiry
	claim("ade-token", adeCurrent, "7d", now.Add(-2*time.Hour))        // latest ADE claim
	alarms := read(nil, http.StatusOK)
	got := map[string]string{}
	for _, alarm := range alarms {
		got[alarm["kind"].(string)] = alarm["window"].(string) + "@" + alarm["expiresAt"].(string)
	}
	if len(alarms) != 2 || got["push-certificate"] != "30d@"+pushCurrent.Format(time.RFC3339Nano) || got["ade-token"] != "7d@"+adeCurrent.Format(time.RFC3339Nano) {
		t.Fatalf("active alarms=%v", got)
	}

	// Renewal: a new current expiry clears the push alarm until a new claim.
	exec(`UPDATE mdm_instance_credentials SET expires_at=$1 WHERE credential_kind='push-certificate'`, now.Add(365*day))
	alarms = read(nil, http.StatusOK)
	if len(alarms) != 1 || alarms[0]["kind"] != "ade-token" {
		t.Fatalf("renewed push certificate still alarms: %v", alarms)
	}

	// The TLS chain alarm shows at its observed expiry inside the published
	// schema, and a renewed chain's observation clears it.
	tlsCurrent := now.Add(10 * day)
	exec(`INSERT INTO mdm_tls_chain_observations(expires_at,observed_at) VALUES($1,clock_timestamp())`, tlsCurrent)
	claim("tls-chain", tlsCurrent, "14d", now.Add(-time.Minute))
	alarms = read(nil, http.StatusOK)
	got = map[string]string{}
	for _, alarm := range alarms {
		got[alarm["kind"].(string)] = alarm["window"].(string) + "@" + alarm["expiresAt"].(string)
	}
	if len(alarms) != 2 || got["tls-chain"] != "14d@"+tlsCurrent.Format(time.RFC3339Nano) {
		t.Fatalf("active alarms with a TLS chain claim=%v", got)
	}
	exec(`UPDATE mdm_tls_chain_observations SET expires_at=$1`, now.Add(365*day))
	if alarms = read(nil, http.StatusOK); len(alarms) != 1 || alarms[0]["kind"] != "ade-token" {
		t.Fatalf("renewed TLS chain still alarms: %v", alarms)
	}

	// An Apps and Books location alarms at its active custody record's expiry
	// inside the published schema. Two locations show the earlier expiry, and a
	// quarantined one stops showing.
	location := func(uid string, expiry time.Time) uuid.UUID {
		t.Helper()
		unit, candidate, active := uuid.New(), uuid.New(), uuid.New()
		exec(`INSERT INTO mdm_apps_books_units(id,library_uid,mdm_info) VALUES($1,$2,'{}')`, unit, uid)
		exec(`INSERT INTO mdm_apps_books_custody_records(id,unit_id,instance_id,kind,library_uid,mdm_info,expected_revision,supported_expiry,expires_at,sealed,imported_by) SELECT $1,$2,instance_id,'import-candidate',$3,'{}',0,$4,$4,decode('01','hex'),$5 FROM brewmdm_instance_identity`, candidate, unit, uid, expiry, user)
		exec(`INSERT INTO mdm_apps_books_custody_records(id,unit_id,instance_id,kind,library_uid,mdm_info,expected_revision,source_candidate,supported_expiry,expires_at,provider_expiry,verified_at,sealed,imported_by) SELECT $1,$2,instance_id,'runtime-token',$3,'{}',0,$6,$4,$4,$4,clock_timestamp(),decode('01','hex'),$5 FROM brewmdm_instance_identity`, active, unit, uid, expiry, user, candidate)
		exec(`INSERT INTO mdm_apps_books_custody_heads(unit_id,revision,credential_version) VALUES($1,1,$2)`, unit, active)
		return unit
	}
	appsNear, appsFar := now.Add(5*day), now.Add(40*day)
	nearUnit := location("credential-alarm-server-sentinel-near", appsNear)
	location("credential-alarm-server-sentinel-far", appsFar)
	claim("apps-and-books-token", appsNear, "7d", now.Add(-2*time.Minute))
	claim("apps-and-books-token", appsFar, "60d", now.Add(-time.Minute))
	apps := func() string {
		t.Helper()
		for _, alarm := range read(nil, http.StatusOK) {
			if alarm["kind"] == "apps-and-books-token" {
				return alarm["window"].(string) + "@" + alarm["expiresAt"].(string)
			}
		}
		return ""
	}
	if got := apps(); got != "7d@"+appsNear.Format(time.RFC3339Nano) {
		t.Fatalf("Apps and Books alarm=%q, want the earlier expiry", got)
	}
	exec(`UPDATE mdm_apps_books_custody_heads SET quarantined=true,revision=2 WHERE unit_id=$1`, nearUnit)
	if got := apps(); got != "60d@"+appsFar.Format(time.RFC3339Nano) {
		t.Fatalf("Apps and Books alarm after quarantine=%q, want the other location", got)
	}
	exec(`UPDATE mdm_apps_books_custody_heads SET quarantined=true,revision=2 WHERE unit_id<>$1`, nearUnit)
	if got := apps(); got != "" {
		t.Fatalf("Apps and Books alarm with no active location=%q", got)
	}

	// Authorization negatives through real session authority.
	read(func(r *http.Request) { r.Header.Del("X-CSRF-Token") }, http.StatusUnauthorized)
	read(func(r *http.Request) { r.Header.Del("Cookie"); r.Header.Set("X-CSRF-Token", "x") }, http.StatusUnauthorized)
	for _, role := range []string{"admin", "operator", "auditor"} {
		exec(`UPDATE access_assignments SET role=$2 WHERE user_id=$1`, user, role)
		if alarms := read(nil, http.StatusOK); len(alarms) != 1 || alarms[0]["kind"] != "ade-token" {
			t.Fatalf("%s alarm state = %v", role, alarms)
		}
	}
}

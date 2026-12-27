package httpapi

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func TestADESetupShowsCurrentBetaCatalogueToOwner(t *testing.T) {
	t.Parallel()
	f := newADEReadFixture(t)
	f.register("BETA-FIXTURE")
	var server, version string
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT server_uuid, secret_version_locator FROM mdm_instance_credentials WHERE credential_kind='ade-token'`).Scan(&server, &version); err != nil {
		t.Fatal(err)
	}
	revision := uuid.MustParse(version)
	otherRevision := uuid.New()
	observed := time.Date(2026, time.June, 8, 10, 0, 0, 0, time.UTC)
	failedAt := observed.Add(time.Hour)
	const privateMaterial = "synthetic-private-beta-material"
	seed := func(binding uuid.UUID, os, title string) uuid.UUID {
		t.Helper()
		id := uuid.New()
		f.exec(`INSERT INTO mdm_beta_publication_material(id,server_id,credential_revision,operating_system,seeding_period,dek_generation,aad_version,nonce,ciphertext,tag)
VALUES ($1,$2,$3,$4,$5,1,1,$6,$7,$8)`, id, server, binding, os, title, make([]byte, 12), []byte(privateMaterial), make([]byte, 16))
		return id
	}
	check := func(status string, observedAt, attemptedAt any, programmes []any) {
		t.Helper()
		res := f.get(adeTokenStatusPath)
		var body map[string]any
		if res.Code != http.StatusOK || res.Header().Get("Cache-Control") != "no-store" || json.Unmarshal(res.Body.Bytes(), &body) != nil {
			t.Fatalf("ADE Setup status did not return non-cacheable JSON: HTTP %d", res.Code)
		}
		want := map[string]any{"status": status, "observedAt": observedAt, "lastAttemptAt": attemptedAt, "programmes": programmes}
		if !reflect.DeepEqual(body["betaCatalogue"], want) {
			t.Fatalf("ADE Setup did not return the expected token-free beta catalogue for %s", status)
		}
		if bytes.Contains(res.Body.Bytes(), []byte(privateMaterial)) || bytes.Contains(res.Body.Bytes(), []byte(base64.StdEncoding.EncodeToString([]byte(privateMaterial)))) || bytes.Contains(res.Body.Bytes(), []byte(revision.String())) {
			t.Fatal("ADE Setup exposed private material or a custody identifier")
		}
	}
	noProgrammes := []any{}
	check("unavailable", nil, nil, noProgrammes)

	seed(revision, "macOS", "Fixture Pilot")
	withdrawn := seed(revision, "iOS", "Withdrawn fixture")
	f.exec(`UPDATE mdm_beta_publication_material SET withdrawn_at=$2 WHERE id=$1`, withdrawn, observed)
	seed(otherRevision, "iOS", "Prior binding fixture")
	// Seed an already completed lookup with fixed times. The application role
	// inserts only the attempt, then updates the outcome and observation times.
	if _, err := f.h.MigrationPool().Exec(f.ctx, `INSERT INTO mdm_beta_catalogue_refresh_state(server_id,credential_revision,attempt,last_completed_at,last_authoritative_at,outcome)
VALUES ($1,$2,1,$3,$3,'available')`, server, revision, observed); err != nil {
		t.Fatalf("seed completed beta catalogue lookup: %v", err)
	}
	pilot := []any{map[string]any{"os": "macOS", "title": "Fixture Pilot"}}
	firstTime := observed.Format(time.RFC3339)
	secondTime := failedAt.Format(time.RFC3339)
	check("available", firstTime, firstTime, pilot)

	// Admin sees the catalogue. Fleet read alone only gives connector status.
	viewer, sid := uuid.New(), uuid.New()
	viewerToken := bytes.Repeat([]byte{0x51}, 32)
	viewerCSRF := bytes.Repeat([]byte{0x52}, 32)
	tokenDigest := profileRemovalHTTPDigest("brewmdm.session-token/v1", viewerToken)
	csrfDigest := profileRemovalHTTPDigest("brewmdm.session-csrf/v1", viewerCSRF)
	f.exec(`WITH person AS (INSERT INTO users(id,state) VALUES($1,'active') RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,'admin',false FROM person`, viewer)
	f.exec(`INSERT INTO sessions(id,user_id,scope,token_digest,csrf_digest,fresh_at,last_seen_at,idle_expires_at,absolute_expires_at) VALUES($1,$2,'general',$3,$4,clock_timestamp(),clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp()+interval '1 hour')`, sid, viewer, tokenDigest[:], csrfDigest[:])
	testdb.SignIn(f.ctx, t, f.h.MigrationPool(), sid)
	req := mdmDeviceRouteRequest(http.MethodGet, adeTokenStatusPath)
	req.Header.Del("Cookie")
	csrf := base64.RawURLEncoding.EncodeToString(viewerCSRF)
	req.AddCookie(&http.Cookie{Name: "__Host-brewmdm-session", Value: base64.RawURLEncoding.EncodeToString(viewerToken), Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
	req.AddCookie(&http.Cookie{Name: "__Host-brewmdm-csrf", Value: csrf, Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
	req.Header.Set("X-CSRF-Token", csrf)
	res := httptest.NewRecorder()
	f.router.ServeHTTP(res, req)
	var admin map[string]json.RawMessage
	if res.Code != http.StatusOK || json.Unmarshal(res.Body.Bytes(), &admin) != nil || !bytes.Contains(admin["betaCatalogue"], []byte("Fixture Pilot")) {
		t.Fatalf("Admin catalogue: HTTP %d", res.Code)
	}
	f.exec(`UPDATE access_assignments SET role='operator' WHERE user_id=$1`, viewer)
	res = httptest.NewRecorder()
	f.router.ServeHTTP(res, req.Clone(f.ctx))
	var ordinary map[string]json.RawMessage
	if res.Code != http.StatusOK || json.Unmarshal(res.Body.Bytes(), &ordinary) != nil || len(ordinary) != 2 || ordinary["asOf"] == nil || ordinary["token"] == nil {
		t.Fatalf("Operator must retain only the existing ADE connection status: HTTP %d", res.Code)
	}

	f.exec(`UPDATE mdm_beta_catalogue_refresh_state SET last_completed_at=$2,outcome='failed' WHERE server_id=$1`, server, failedAt)
	check("unavailable", firstTime, secondTime, pilot)
	f.exec(`UPDATE mdm_beta_publication_material SET withdrawn_at=$3 WHERE server_id=$1 AND credential_revision=$2 AND withdrawn_at IS NULL`, server, revision, failedAt)
	f.exec(`UPDATE mdm_beta_catalogue_refresh_state SET last_completed_at=$2,last_authoritative_at=$2,outcome='empty' WHERE server_id=$1`, server, failedAt)
	check("empty", secondTime, secondTime, noProgrammes)
	f.exec(`UPDATE mdm_beta_catalogue_refresh_state SET outcome='disabled' WHERE server_id=$1`, server)
	check("disabled", secondTime, secondTime, noProgrammes)
}

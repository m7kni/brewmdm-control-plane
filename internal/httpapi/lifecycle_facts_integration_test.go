package httpapi

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/devicefacts"
	"github.com/m7kni/brewmdm-control-plane/internal/lifecycledeadline"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb/rolefixture"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

type lifecycleFactsFixture struct {
	db           *pgxpool.Pool
	router       http.Handler
	exec         func(*testing.T, string, ...any)
	seedEndpoint func(*testing.T, string, string, []byte, any, any)
	ownerRequest func(string) *httptest.ResponseRecorder
	post         func([]byte, []byte) *httptest.ResponseRecorder
}

func newLifecycleFactsFixture(ctx context.Context, t *testing.T, h *testdb.Harness, configure ...func(*RouterConfig)) lifecycleFactsFixture {
	t.Helper()
	owner, err := rolefixture.Create(ctx, h.ApplicationPool(), rolefixture.RoleSpec{Role: "owner"})
	if err != nil {
		t.Fatal(err)
	}
	return lifecycleFactsForOwner(ctx, t, h, owner.String(), configure...)
}

func lifecycleFactsForOwner(ctx context.Context, t *testing.T, h *testdb.Harness, ownerID string, configure ...func(*RouterConfig)) lifecycleFactsFixture {
	t.Helper()
	db := h.ApplicationPool()
	exec := func(t *testing.T, query string, args ...any) {
		t.Helper()
		if _, err := db.Exec(ctx, query, args...); err != nil {
			t.Fatal(err)
		}
	}
	sessionID := uuid.NewString()
	token, csrf := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32)
	td := sha256.Sum256(append([]byte("brewmdm.session-token/v1\x00"), token...))
	cd := sha256.Sum256(append([]byte("brewmdm.session-csrf/v1\x00"), csrf...))
	exec(t, `INSERT INTO sessions(id,user_id,scope,token_digest,csrf_digest,fresh_at,last_seen_at,idle_expires_at,absolute_expires_at) VALUES($1,$2,'general',$3,$4,clock_timestamp(),clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp()+interval '2 hours')`, sessionID, ownerID, td[:], cd[:])
	testdb.SignIn(ctx, t, h.MigrationPool(), sessionID)
	seedEndpoint := func(t *testing.T, id, name string, bearer []byte, platform, prefix any) {
		t.Helper()
		keyID, challengeID := uuid.NewString(), uuid.NewString()
		ad := sha256.Sum256(bearer)
		exec(t, `INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,enrollment_approving_owner_user_id,created_at,platform,homebrew_prefix) VALUES($1,$2,'test','active',$3,clock_timestamp(),$4,$5)`, id, name, ownerID, platform, prefix)
		exec(t, `INSERT INTO device_keys(id,device_id,generation,public_key,status,created_at) VALUES($1,$2,1,$3,'active',clock_timestamp())`, keyID, id, []byte("fixture-public-key"))
		exec(t, `INSERT INTO device_authentication_challenges(id,device_id,key_id,challenge_digest,body_digest,purpose,status,issued_at,expires_at,consumed_at) VALUES($1,$2,$3,$4,$5,'device-session','consumed',clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp())`, challengeID, id, keyID, []byte("fixture-challenge"), []byte("fixture-body"))
		exec(t, `INSERT INTO device_sessions(id,device_id,key_id,authentication_challenge_id,token_digest,status,created_at,last_seen_at,idle_expires_at,absolute_expires_at) VALUES($1,$2,$3,$4,$5,'active',clock_timestamp(),clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp()+interval '2 hours')`, uuid.NewString(), id, keyID, challengeID, ad[:])
	}
	sessions := auth.NewStore(db)
	config := RouterConfig{
		ReleaseVersion: "test", Ready: waveOneReadinessFunc(func(context.Context) error { return nil }), BrowserSessions: sessions, BrowserOrigin: "https://control.example.test",
		DeviceFacts:        &DeviceFactsRoutesConfig{Authority: NewAgentSessionAuthorizer(db), Sessions: sessions, Service: devicefacts.NewService(db), ExpectedOrigin: "https://control.example.test"},
		LifecycleDeadlines: &LifecycleDeadlineRoutesConfig{Sessions: sessions, Reads: lifecycledeadline.NewService(db, 20), ExpectedOrigin: "https://control.example.test", ResponseBytes: 1 << 20},
	}
	for _, apply := range configure {
		apply(&config)
	}
	router, err := NewRouter(config)
	if err != nil {
		t.Fatal(err)
	}
	ownerRequest := func(path string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, path, nil).WithContext(ctx)
		// AddCookie emits only name/value pairs on a request; these attributes
		// leave the Cookie wire bytes unchanged (this is not Set-Cookie).
		req.AddCookie(&http.Cookie{Name: "__Host-brewmdm-session", Value: base64.RawURLEncoding.EncodeToString(token), Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
		req.AddCookie(&http.Cookie{Name: "__Host-brewmdm-csrf", Value: base64.RawURLEncoding.EncodeToString(csrf), Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
		req.Header.Set("X-CSRF-Token", base64.RawURLEncoding.EncodeToString(csrf))
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.Header.Set("Sec-Fetch-Mode", "cors")
		res := httptest.NewRecorder()
		router.ServeHTTP(res, req)
		return res
	}
	post := func(body []byte, bearer []byte) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/agent/v1/device-facts", bytes.NewReader(body)).WithContext(ctx)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+base64.RawURLEncoding.EncodeToString(bearer))
		res := httptest.NewRecorder()
		router.ServeHTTP(res, req)
		return res
	}
	return lifecycleFactsFixture{db: db, router: router, exec: exec, seedEndpoint: seedEndpoint, ownerRequest: ownerRequest, post: post}
}

// This crosses the mounted agent/device-session and owner HTTP boundaries with
// real PostgreSQL collaborators. The session is seeded after authentication;
// this is not a proof of the separate signed challenge exchange or a collector.
func TestLifecycleFactsV2MountedHTTPPersistenceAndOwnerRead(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	f := newLifecycleFactsFixture(ctx, t, startLedgerSchemaHarness(t))
	db, post, ownerRequest := f.db, f.post, f.ownerRequest
	const deviceID = "11111111-1111-4111-8111-111111111111"
	agentToken := bytes.Repeat([]byte{3}, 32)
	f.seedEndpoint(t, deviceID, "Lab Mac", agentToken, "macos", "/opt/homebrew")
	ownerGet := func(t *testing.T, path string) *httptest.ResponseRecorder {
		t.Helper()
		res := ownerRequest(path)
		if res.Code != http.StatusOK {
			t.Fatalf("owner GET %s: %d %s", path, res.Code, res.Body.String())
		}
		return res
	}
	readDrift := func(t *testing.T) lifecycledeadline.Report {
		t.Helper()
		var report lifecycledeadline.Report
		if err := json.Unmarshal(ownerGet(t, "/api/v1/inventory/homebrew/lifecycle-deadlines").Body.Bytes(), &report); err != nil {
			t.Fatal(err)
		}
		return report
	}
	before := readDrift(t)
	if len(before.PrefixDrift.AffectedDevices) != 0 || len(before.PrefixDrift.UnknownDevices) != 1 {
		t.Fatalf("before ingest: %+v", before.PrefixDrift)
	}
	at := time.Now().UTC().Add(-time.Minute).Truncate(time.Second)
	raw := []byte(`{"hashRevision":"brewmdm.device-facts/v2","collectedAt":"` + at.Format(time.RFC3339) + `","operatingSystem":{"name":"macOS","version":"26.1","build":"25B78"},"hardware":{"modelIdentifier":null,"marketingName":null,"architecture":"arm64","chip":null,"physicalMemoryBytes":null,"storageCapacityBytes":null,"storageFreeBytes":null,"serialNumber":null},"runtime":{"uptimeSeconds":null,"lastBootAt":null,"locale":null,"timeZone":null},"security":{"systemIntegrityProtectionEnabled":null,"fileVaultEnabled":null,"gatekeeperEnabled":null,"firewallEnabled":null,"secureBoot":null,"xprotectVersion":null},"homebrewPrefixObservations":{"optHomebrew":"present","usrLocal":"present"}}`)
	res := post(raw, agentToken)
	var result devicefacts.ReportResult
	if res.Code != http.StatusOK || json.Unmarshal(res.Body.Bytes(), &result) != nil || result.Status != "committed" || !result.BecameCurrent {
		t.Fatalf("agent ingest: %d %s", res.Code, res.Body.String())
	}
	var revision, opt, usr string
	var digest []byte
	if err := db.QueryRow(ctx, `SELECT facts->>'hashRevision',facts->'homebrewPrefixObservations'->>'optHomebrew',facts->'homebrewPrefixObservations'->>'usrLocal',content_digest FROM device_fact_observations WHERE id=$1 AND device_id=$2`, result.ObservationID, deviceID).Scan(&revision, &opt, &usr, &digest); err != nil {
		t.Fatal(err)
	}
	want := sha256.Sum256(raw)
	if revision != "brewmdm.device-facts/v2" || opt != "present" || usr != "present" || !bytes.Equal(digest, want[:]) {
		t.Fatal("stored report lost v2 bytes or prefix pair")
	}
	var current struct {
		ObservationID string          `json:"observationId"`
		Facts         json.RawMessage `json:"facts"`
	}
	if err := json.Unmarshal(ownerGet(t, "/api/v1/devices/"+deviceID+"/facts").Body.Bytes(), &current); err != nil {
		t.Fatal(err)
	}
	currentBytes := current.Facts
	if current.ObservationID != result.ObservationID || !bytes.Contains(currentBytes, []byte(`"homebrewPrefixObservations":{"optHomebrew":"present","usrLocal":"present"}`)) {
		t.Fatalf("owner facts readback: %+v %s", current, currentBytes)
	}
	report := readDrift(t)
	drift := report.PrefixDrift
	if len(drift.AffectedDevices) != 1 || len(drift.UnknownDevices) != 0 {
		t.Fatalf("after ingest: %+v", drift)
	}
	flagged := drift.AffectedDevices[0]
	if flagged.ID != deviceID || flagged.Observation == nil || flagged.Observation.ObservationID != result.ObservationID || flagged.Observation.Freshness != "current" || flagged.Observation.HomebrewPrefixObservations == nil || *flagged.Observation.HomebrewPrefixObservations != (lifecycledeadline.PrefixObservations{OptHomebrew: "present", UsrLocal: "present"}) {
		t.Fatalf("flagged provenance: %+v", flagged)
	}
	// Normalize only volatile provenance for the test-only browser capture. The
	// report and its classification come from the real mounted owner handler.
	fixed := time.Date(2026, 10, 28, 6, 0, 0, 0, time.UTC)
	age := drift.EvaluatedAt.Sub(drift.StaleCutoff)
	report.PrefixDrift.EvaluatedAt = fixed
	report.PrefixDrift.StaleCutoff = fixed.Add(-age)
	observation := report.PrefixDrift.AffectedDevices[0].Observation
	observation.ObservationID = "22222222-2222-4222-8222-222222222222"
	observation.CollectedAt = fixed.Add(-time.Minute)
	observation.AcceptedAt = fixed
	capture, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	capture = append(capture, '\n')
	const path = "testdata/lifecycle-facts/dual-prefix.json"
	if os.Getenv("UPDATE_LIFECYCLE_FACTS_FIXTURES") == "1" {
		if err := os.MkdirAll("testdata/lifecycle-facts", 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, capture, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	saved, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(saved, capture) {
		t.Fatal("mounted lifecycle capture drift; regenerate with UPDATE_LIFECYCLE_FACTS_FIXTURES=1")
	}

	v3At := at.Add(time.Second)
	v3 := bytes.ReplaceAll(raw, []byte(at.Format(time.RFC3339)), []byte(v3At.Format(time.RFC3339)))
	v3 = bytes.Replace(v3, []byte(`"brewmdm.device-facts/v2"`), []byte(`"brewmdm.device-facts/v3", "platform":"macos"`), 1)
	v3 = append([]byte("\n "), v3...) // The ingress digest includes whitespace; JSONB readback does not.
	v1 := bytes.Replace(raw, []byte(`brewmdm.device-facts/v2`), []byte(`brewmdm.device-facts/v1`), 1)
	v1 = bytes.Replace(v1, []byte(`,"homebrewPrefixObservations":{"optHomebrew":"present","usrLocal":"present"}`), nil, 1)
	type storedState struct {
		count int
		head  string
	}
	state := func(t *testing.T, f lifecycleFactsFixture, id string) (s storedState) {
		t.Helper()
		if err := f.db.QueryRow(ctx, `SELECT (SELECT count(*) FROM device_fact_observations WHERE device_id=$1),
			COALESCE((SELECT observation_id::text FROM device_fact_heads WHERE device_id=$1),'')`, id).Scan(&s.count, &s.head); err != nil {
			t.Fatal(err)
		}
		return s
	}
	accept := func(t *testing.T, f lifecycleFactsFixture, body, bearer []byte, status string) devicefacts.ReportResult {
		t.Helper()
		res := f.post(body, bearer)
		var receipt devicefacts.ReportResult
		if res.Code != http.StatusOK || json.Unmarshal(res.Body.Bytes(), &receipt) != nil || receipt.Status != status || !receipt.BecameCurrent {
			t.Fatalf("report %s: %d %s", status, res.Code, res.Body.String())
		}
		return receipt
	}
	refuse := func(t *testing.T, f lifecycleFactsFixture, name, id string, body, bearer []byte, wantStatus int) {
		t.Helper()
		before := state(t, f, id)
		res := f.post(body, bearer)
		if res.Code != wantStatus || strings.Contains(res.Body.String(), "observationId") || state(t, f, id) != before {
			t.Fatalf("%s: expected %d and no receipt or mutation, got %d %s", name, wantStatus, res.Code, res.Body.String())
		}
	}
	sameFacts := func(sent, read []byte) bool {
		var sentMembers, readMembers map[string]any
		return json.Unmarshal(sent, &sentMembers) == nil && json.Unmarshal(read, &readMembers) == nil && reflect.DeepEqual(sentMembers, readMembers)
	}

	t.Run("mac-v3", func(t *testing.T) {
		macPath := "/api/v1/devices/" + deviceID + "/facts"
		mac := accept(t, f, v3, agentToken, "committed")
		replay := accept(t, f, v3, agentToken, "replayed")
		replay.Status = "committed"
		if replay != mac || !mac.CollectedAt.Equal(v3At) || mac.ObservationID == result.ObservationID {
			t.Fatalf("v3 receipt or replay disagrees: %v, %v", mac, replay)
		}
		var storedDigest []byte
		if err := db.QueryRow(ctx, `SELECT content_digest FROM device_fact_observations WHERE id=$1 AND device_id=$2`, mac.ObservationID, deviceID).Scan(&storedDigest); err != nil {
			t.Fatal(err)
		}
		want := sha256.Sum256(v3)
		if !bytes.Equal(storedDigest, want[:]) {
			t.Fatal("the digest did not cover the original v3 body")
		}
		got := ownerRequest(macPath)
		if got.Code != http.StatusOK || json.Unmarshal(got.Body.Bytes(), &current) != nil || current.ObservationID != mac.ObservationID {
			t.Fatalf("v3 current: %d %s", got.Code, got.Body.String())
		}
		if !sameFacts(v3, current.Facts) {
			t.Fatalf("v3 readback changed the facts: %s", current.Facts)
		}
		projected := readDrift(t).PrefixDrift
		if len(projected.AffectedDevices) != 1 || projected.AffectedDevices[0].Observation == nil || projected.AffectedDevices[0].Observation.ObservationID != mac.ObservationID {
			t.Fatalf("lifecycle drift lost the current v3 pair: %+v", projected)
		}

		if got := state(t, f, deviceID); got != (storedState{count: 2, head: mac.ObservationID}) {
			t.Fatalf("expected only the v2 and v3 observations: %+v", got)
		}
		refuse(t, f, "same time, different bytes", deviceID, bytes.TrimSpace(v3), agentToken, http.StatusConflict)
		badPlatform := bytes.Replace(v3, []byte(`"platform":"macos"`), []byte(`"platform":"other"`), 1)
		wrongBranch := bytes.Replace(v3, []byte(`"platform":"macos"`), []byte(`"platform":"linux"`), 1)
		duplicate := bytes.Replace(v3, []byte(`"platform":"macos"`), []byte(`"platform":"macos","platform":"macos"`), 1)
		refuse(t, f, "unknown platform", deviceID, badPlatform, agentToken, http.StatusBadRequest)
		refuse(t, f, "wrong branch", deviceID, wrongBranch, agentToken, http.StatusBadRequest)
		refuse(t, f, "duplicate discriminator", deviceID, duplicate, agentToken, http.StatusBadRequest)
		refuse(t, f, "bad authority", deviceID, v3, bytes.Repeat([]byte{6}, 32), http.StatusUnauthorized)

		linuxID := uuid.NewString()
		linuxToken := bytes.Repeat([]byte{4}, 32)
		f.seedEndpoint(t, linuxID, "Linux Fixture", linuxToken, "linux", "/home/linuxbrew/.linuxbrew")
		linux := []byte(`{"hashRevision":"brewmdm.device-facts/v3","platform":"linux","collectedAt":"` + v3At.Format(time.RFC3339) + `",` +
			`"operatingSystem":{"name":"Linux","distributionId":null,"version":null,"kernelRelease":"6.14.0"},` +
			`"hardware":{"modelIdentifier":null,"marketingName":null,"architecture":"x86_64","chip":null,"physicalMemoryBytes":null,"storageCapacityBytes":null,"storageFreeBytes":null,"serialNumber":null},` +
			`"runtime":{"uptimeSeconds":null,"lastBootAt":null,"locale":null,"timeZone":null},` +
			`"security":{"uefiSecureBoot":"unknown","kernelLockdown":"unknown","selinux":"unknown","appArmor":"unknown","rootVolumeEncryption":"unknown"}}`)
		if _, err := protocol.DecodeDeviceFactsV3(linux); err != nil {
			t.Fatal("invalid Linux test fixture", err)
		}
		refuse(t, f, "Linux facts on Mac", deviceID, linux, agentToken, http.StatusUnauthorized)
		// A Linux device reports its own facts, and the Owner reads them back
		// (m7kni/brewmdm-linux-agent#61). Every Mac shape stays refused for it.
		own := accept(t, f, linux, linuxToken, "committed")
		read := ownerRequest("/api/v1/devices/" + linuxID + "/facts")
		if read.Code != http.StatusOK || json.Unmarshal(read.Body.Bytes(), &current) != nil || current.ObservationID != own.ObservationID || !sameFacts(linux, current.Facts) {
			t.Fatalf("Linux current: %d %s", read.Code, read.Body.String())
		}
		refuse(t, f, "Mac v3 on Linux", linuxID, v3, linuxToken, http.StatusUnauthorized)
		refuse(t, f, "v1 on Linux", linuxID, v1, linuxToken, http.StatusUnauthorized)
		refuse(t, f, "v2 on Linux", linuxID, raw, linuxToken, http.StatusUnauthorized)
	})

	t.Run("legacy-unclassified", func(t *testing.T) {
		// Restore only the predecessor's nullable platform fields. The mounted
		// Owner read also needs the current identity and assignment schema.
		h := startLedgerSchemaHarness(t)
		if _, err := h.MigrationPool().Exec(ctx, `ALTER TABLE managed_endpoints ALTER COLUMN platform DROP NOT NULL, ALTER COLUMN homebrew_prefix DROP NOT NULL`); err != nil {
			t.Fatal(err)
		}
		legacy := newLifecycleFactsFixture(ctx, t, h)
		legacyID, legacyToken := uuid.NewString(), bytes.Repeat([]byte{5}, 32)
		legacy.seedEndpoint(t, legacyID, "Unclassified Fixture", legacyToken, nil, nil)
		var unclassified bool
		if err := legacy.db.QueryRow(ctx, `SELECT platform IS NULL AND homebrew_prefix IS NULL FROM managed_endpoints WHERE id=$1`, legacyID).Scan(&unclassified); err != nil || !unclassified {
			t.Fatalf("legacy fixture did not retain both NULLs: %v", err)
		}
		legacyPath := "/api/v1/devices/" + legacyID + "/facts"
		v2Next := bytes.Replace(raw, []byte(at.Format(time.RFC3339)), []byte(v3At.Format(time.RFC3339)), 1)
		for _, body := range [][]byte{v1, v2Next} {
			receipt := accept(t, legacy, body, legacyToken, "committed")
			res := legacy.ownerRequest(legacyPath)
			if res.Code != http.StatusOK || json.Unmarshal(res.Body.Bytes(), &current) != nil || current.ObservationID != receipt.ObservationID || !sameFacts(body, current.Facts) {
				t.Fatalf("unclassified legacy read: %d %s", res.Code, res.Body.String())
			}
		}
		refuse(t, legacy, "Mac v3 on unclassified endpoint", legacyID, v3, legacyToken, http.StatusUnauthorized)

		// Seed a matching digest under a refused endpoint to establish that
		// classification precedes replay, and that the current GET hides it too.
		seeded := uuid.NewString()
		seedAt := v3At.Add(time.Second)
		v3Later := bytes.Replace(v3, []byte(v3At.Format(time.RFC3339)), []byte(seedAt.Format(time.RFC3339)), 1)
		seedDigest := sha256.Sum256(v3Later)
		legacy.exec(t, `INSERT INTO device_fact_observations (id,device_id,collected_at,accepted_at,content_digest,facts) VALUES ($1,$2,$3,clock_timestamp(),$4,$5::jsonb)`, seeded, legacyID, seedAt, seedDigest[:], v3Later)
		legacy.exec(t, `UPDATE device_fact_heads SET observation_id=observation.id,collected_at=observation.collected_at,accepted_at=observation.accepted_at FROM device_fact_observations AS observation WHERE device_fact_heads.device_id=$1 AND observation.id=$2`, legacyID, seeded)
		refuse(t, legacy, "stored digest on unclassified endpoint", legacyID, v3Later, legacyToken, http.StatusUnauthorized)
		if res := legacy.ownerRequest(legacyPath); res.Code != http.StatusNotFound {
			t.Fatalf("disallowed v3 head exposed: %d %s", res.Code, res.Body.String())
		}
	})

	t.Run("openapi", func(t *testing.T) {
		assertServedDeviceFactsOpenAPI(t, f.router)
	})
}

func assertServedDeviceFactsOpenAPI(t *testing.T, router http.Handler) {
	t.Helper()
	res := httptest.NewRecorder()
	router.ServeHTTP(res, httptest.NewRequest(http.MethodGet, "/api/v1/openapi.json", nil))
	type schema struct {
		Ref                  string            `json:"$ref"`
		OneOf                []schema          `json:"oneOf"`
		Properties           map[string]schema `json:"properties"`
		Required             []string          `json:"required"`
		Const                string            `json:"const"`
		AdditionalProperties *bool             `json:"additionalProperties"`
	}
	type content struct {
		Content map[string]struct {
			Schema schema `json:"schema"`
		} `json:"content"`
	}
	var document struct {
		Paths      map[string]map[string]json.RawMessage `json:"paths"`
		Components struct {
			Schemas map[string]json.RawMessage `json:"schemas"`
		} `json:"components"`
	}
	if res.Code != http.StatusOK {
		t.Fatalf("OpenAPI status: %d", res.Code)
	}
	decode := func(raw []byte, out any) {
		t.Helper()
		if err := json.Unmarshal(raw, out); err != nil {
			t.Fatal(err)
		}
	}
	decode(res.Body.Bytes(), &document)
	var post struct {
		RequestBody content `json:"requestBody"`
	}
	var get struct {
		Responses map[string]content `json:"responses"`
	}
	decode(document.Paths["/agent/v1/device-facts"]["post"], &post)
	decode(document.Paths["/api/v1/devices/{deviceId}/facts"]["get"], &get)
	report := post.RequestBody.Content["application/json"].Schema
	current := get.Responses["200"].Content["application/json"].Schema.Properties["facts"]
	for _, union := range []schema{report, current} {
		if len(union.OneOf) != 6 {
			t.Fatalf("expected six served alternatives, got %+v", union.OneOf)
		}
		for _, name := range []string{"DeviceFactsV1", "DeviceFactsV2", "MacOSDeviceFactsV3", "MacOSDeviceFactsV4", "LinuxDeviceFactsV3", "LinuxDeviceFactsV5"} {
			if !slices.ContainsFunc(union.OneOf, func(s schema) bool { return s.Ref == "#/components/schemas/"+name }) {
				t.Fatalf("served facts union omits %s", name)
			}
		}
	}
	var linux, ubuntu schema
	decode(document.Components.Schemas["LinuxDeviceFactsV3"], &linux)
	decode(document.Components.Schemas["LinuxDeviceFactsV5"], &ubuntu)
	if linux.Properties["platform"].Const != "linux" || linux.Properties["hashRevision"].Const != "brewmdm.device-facts/v3" || linux.AdditionalProperties == nil || *linux.AdditionalProperties || linux.Properties["ubuntuSecurityUpdates"].OneOf != nil {
		t.Fatal("Linux v3 must remain closed without an assessment")
	}
	system := ubuntu.Properties["operatingSystem"].Properties
	assessment := ubuntu.Properties["ubuntuSecurityUpdates"].OneOf
	if ubuntu.Properties["platform"].Const != "linux" || ubuntu.Properties["hashRevision"].Const != "brewmdm.device-facts/v5" || system["distributionId"].Const != "ubuntu" || system["version"].Const != "24.04" || !slices.Contains(ubuntu.Required, "ubuntuSecurityUpdates") ||
		len(assessment) != 2 || !slices.Equal(assessment[0].Required, []string{"state"}) || !slices.Equal(assessment[1].Required, []string{"state", "observedAt", "indexExpiresAt", "updates"}) {
		t.Fatal("v5 must require either an unavailable or stale state or a complete Ubuntu assessment")
	}
	var mac schema
	decode(document.Components.Schemas["MacOSDeviceFactsV3"], &mac)
	if mac.AdditionalProperties == nil || *mac.AdditionalProperties || !slices.Contains(mac.Required, "platform") || mac.Properties["platform"].Const != "macos" || mac.Properties["hashRevision"].Const != "brewmdm.device-facts/v3" {
		t.Fatalf("OpenAPI did not describe a closed Mac v3 branch: %+v", mac)
	}
	var v4 schema
	decode(document.Components.Schemas["MacOSDeviceFactsV4"], &v4)
	tools := v4.Properties["commandLineTools"]
	if v4.AdditionalProperties == nil || *v4.AdditionalProperties || !slices.Contains(v4.Required, "platform") || !slices.Contains(v4.Required, "commandLineTools") || v4.Properties["platform"].Const != "macos" || v4.Properties["hashRevision"].Const != "brewmdm.device-facts/v4" || tools.AdditionalProperties == nil || *tools.AdditionalProperties || !slices.Equal(tools.Required, []string{"state", "version", "path"}) {
		t.Fatalf("OpenAPI did not describe a closed Mac v4 branch with required CLT facts: %+v", v4)
	}
}

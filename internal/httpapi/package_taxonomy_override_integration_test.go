package httpapi

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/packagetaxonomy"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	browserauth "github.com/m7kni/brewmdm-protocol/go/browserauth"
)

const packageTaxonomyOverrideTestOrigin = "https://control.example.test"
const packageTaxonomyOverridePath = "/api/v1/package-taxonomy/packages/formula/homebrew%2Fcore%2Fsecure-client"

type packageTaxonomyOverrideActor struct {
	session, csrf string
	userID        string
}

func seedPackageTaxonomyOverrideActor(ctx context.Context, t *testing.T, h *testdb.Harness, role string, fill byte) packageTaxonomyOverrideActor {
	t.Helper()
	session, _ := seedOwnerEnrollmentSession(ctx, t, h, role)
	sessionToken := bytes.Repeat([]byte{fill}, int(browserauth.BrowserAuthGeneralSessionTokenBytes))
	csrfToken := bytes.Repeat([]byte{fill + 1}, int(browserauth.BrowserAuthGeneralSessionCsrfTokenBytes))
	tokenDigest := sha256.Sum256(append([]byte("brewmdm.session-token/v1\x00"), sessionToken...))
	csrfDigest := sha256.Sum256(append([]byte("brewmdm.session-csrf/v1\x00"), csrfToken...))
	if _, err := h.ApplicationPool().Exec(ctx, `UPDATE sessions SET token_digest=$1, csrf_digest=$2 WHERE id=$3`, tokenDigest[:], csrfDigest[:], session.ID); err != nil {
		t.Fatal(err)
	}
	return packageTaxonomyOverrideActor{
		session: base64.RawURLEncoding.EncodeToString(sessionToken), csrf: base64.RawURLEncoding.EncodeToString(csrfToken), userID: session.UserID,
	}
}

func (actor packageTaxonomyOverrideActor) request(method, path, body string) *http.Request {
	var reader *strings.Reader
	if body != "" {
		reader = strings.NewReader(body)
	} else {
		reader = strings.NewReader("")
	}
	request := httptest.NewRequest(method, path, reader)
	request.Header.Add("Cookie", "__Host-brewmdm-session="+actor.session+"; __Host-brewmdm-csrf="+actor.csrf)
	request.Header.Set("X-CSRF-Token", actor.csrf)
	request.Header.Set("Sec-Fetch-Site", "same-origin")
	request.Header.Set("Sec-Fetch-Mode", "cors")
	if method != http.MethodGet {
		request.Header.Set("Origin", packageTaxonomyOverrideTestOrigin)
	}
	if body != "" {
		request.Header.Set("Content-Type", "application/json")
	}
	return request
}

type packageTaxonomyOverrideRecord struct {
	Identity      string   `json:"identity"`
	AutomaticTags []string `json:"automaticTags"`
	Tags          []string `json:"tags"`
	Overridden    bool     `json:"overridden"`
}

func TestPackageTaxonomyReadWithoutCategories(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	source, err := dbschema.Source()
	if err != nil {
		t.Fatal(err)
	}
	h := testdb.StartWithSchema(t, source)
	owner := seedPackageTaxonomyOverrideActor(ctx, t, h, "owner", 0x41)
	// The current inventory can report an installation without catalogue metadata.
	if _, err := h.ApplicationPool().Exec(ctx, `
		WITH endpoint AS (
		    INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,enrollment_approving_owner_user_id,created_at,platform,homebrew_prefix)
		    VALUES(gen_random_uuid(),'Taxonomy fixture','test','active',$1,clock_timestamp(),'macos','/opt/homebrew') RETURNING id,created_at
		), descriptor AS (
		    INSERT INTO homebrew_inventory_evidence_descriptors(device_id,evidence_digest,codec,raw_byte_length,created_at)
		    SELECT id,'\x01','gzip',1,created_at FROM endpoint RETURNING device_id,evidence_digest,created_at
		), observation AS (
		    INSERT INTO homebrew_inventory_observations(device_id,observation_id,collected_at,accepted_at,last_seen_collected_at,
		        last_seen_accepted_at,agent_version,homebrew_version,content_hash,evidence_digest,became_current,projection_outcome)
		    SELECT device_id,gen_random_uuid(),created_at,created_at,created_at,created_at,'test','test','test',evidence_digest,true,'baseline'
		    FROM descriptor RETURNING device_id,observation_id,collected_at
		)
		INSERT INTO device_homebrew_inventory_current_packages(device_id,kind,tap_key,token,observation_id,first_observed_at,facts)
		SELECT device_id,'formula','','secure-client',observation_id,collected_at,'{"installed":[{"version":"1"}]}' FROM observation`,
		owner.userID); err != nil {
		t.Fatal(err)
	}
	service := packagetaxonomy.NewService(h.ApplicationPool())
	router := chi.NewRouter()
	if err := MountPackageTaxonomyRoutes(router, PackageTaxonomyRoutesConfig{
		Sessions: auth.NewStore(h.ApplicationPool()), Reads: service, Writes: service,
		ExpectedOrigin: packageTaxonomyOverrideTestOrigin, ResponseBytes: 4096,
	}); err != nil {
		t.Fatal(err)
	}
	request := owner.request(http.MethodGet, packageTaxonomyOverridePath, "")
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusOK || strings.TrimSpace(response.Body.String()) != "null" {
		t.Fatalf("missing taxonomy should be a successful empty read: HTTP %d", response.Code)
	}
	response = httptest.NewRecorder()
	router.ServeHTTP(response, httptest.NewRequest(http.MethodGet, packageTaxonomyOverridePath, nil))
	if response.Code == http.StatusOK {
		t.Fatal("missing taxonomy bypassed browser authentication")
	}
}

func TestPackageTaxonomyOverrideRoutesSetClearAuditAndSurviveRederivation(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	source, err := dbschema.Source()
	if err != nil {
		t.Fatal(err)
	}
	h := testdb.StartWithSchema(t, source)
	owner := seedPackageTaxonomyOverrideActor(ctx, t, h, "owner", 0x41)
	auditor := seedPackageTaxonomyOverrideActor(ctx, t, h, "auditor", 0x51)
	service := packagetaxonomy.NewService(h.ApplicationPool())
	metadata := packagetaxonomy.PackageMetadata{Kind: "formula", TapKey: "homebrew/core", Token: "secure-client", Description: "Security administration tool", Homepage: "https://example.test/secure-client"}
	if err := service.Upsert(ctx, metadata); err != nil {
		t.Fatal(err)
	}
	router := chi.NewRouter()
	if err := MountPackageTaxonomyRoutes(router, PackageTaxonomyRoutesConfig{
		Sessions: auth.NewStore(h.ApplicationPool()), Reads: service, Writes: service,
		ExpectedOrigin: packageTaxonomyOverrideTestOrigin, ResponseBytes: 4096,
	}); err != nil {
		t.Fatal(err)
	}
	serve := func(request *http.Request) *httptest.ResponseRecorder {
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		return response
	}
	read := func(actor packageTaxonomyOverrideActor) packageTaxonomyOverrideRecord {
		t.Helper()
		response := serve(actor.request(http.MethodGet, packageTaxonomyOverridePath, ""))
		var record packageTaxonomyOverrideRecord
		if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &record) != nil {
			t.Fatalf("read response=%d body=%s", response.Code, response.Body.String())
		}
		return record
	}
	count := func(query string, args ...any) (n int) {
		t.Helper()
		if err := h.ApplicationPool().QueryRow(ctx, query, args...).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	const overrides = `SELECT count(*) FROM package_taxonomy_overrides`
	const events = `SELECT count(*) FROM audit_events WHERE event_type='package.taxonomy.override.changed'`

	if got := read(owner); got.Overridden || strings.Join(got.Tags, ",") != "security" || got.Identity != "homebrew/core/secure-client" {
		t.Fatalf("automatic record = %+v", got)
	}

	// AC1: a session without fleet.metadata.manage is refused and nothing changes.
	for _, request := range []*http.Request{
		auditor.request(http.MethodPut, packageTaxonomyOverridePath+"/override", `{"tags":["communication"]}`),
		auditor.request(http.MethodDelete, packageTaxonomyOverridePath+"/override", ""),
	} {
		if response := serve(request); response.Code != http.StatusForbidden {
			t.Fatalf("auditor %s response=%d body=%s", request.Method, response.Code, response.Body.String())
		}
	}
	missingCSRF := owner.request(http.MethodPut, packageTaxonomyOverridePath+"/override", `{"tags":["communication"]}`)
	missingCSRF.Header.Del("X-CSRF-Token")
	wrongOrigin := owner.request(http.MethodPut, packageTaxonomyOverridePath+"/override", `{"tags":["communication"]}`)
	wrongOrigin.Header.Set("Origin", "https://evil.example.test")
	for name, request := range map[string]*http.Request{"missing csrf": missingCSRF, "wrong origin": wrongOrigin} {
		if response := serve(request); response.Code < 400 || response.Code >= 500 {
			t.Fatalf("%s response=%d", name, response.Code)
		}
	}
	if count(overrides) != 0 || count(events) != 0 {
		t.Fatal("a refused request changed an override or wrote an audit event")
	}

	// AC1: the authorised session sets, then clears.
	if response := serve(owner.request(http.MethodPut, packageTaxonomyOverridePath+"/override", `{"tags":["communication","browsers"]}`)); response.Code != http.StatusOK {
		t.Fatalf("set response=%d body=%s", response.Code, response.Body.String())
	}
	if got := read(auditor); !got.Overridden || strings.Join(got.Tags, ",") != "browsers,communication" || strings.Join(got.AutomaticTags, ",") != "security" {
		t.Fatalf("corrected record = %+v", got)
	}

	// AC3: a later re-derivation of the same package keeps the correction.
	metadata.Description = "Database developer tool"
	if err := service.Upsert(ctx, metadata); err != nil {
		t.Fatal(err)
	}
	if got := read(owner); !got.Overridden || strings.Join(got.Tags, ",") != "browsers,communication" || strings.Join(got.AutomaticTags, ",") != "databases,developer-tools" {
		t.Fatalf("record after re-derivation = %+v", got)
	}

	if response := serve(owner.request(http.MethodDelete, packageTaxonomyOverridePath+"/override", "")); response.Code != http.StatusOK {
		t.Fatalf("clear response=%d body=%s", response.Code, response.Body.String())
	}
	if got := read(owner); got.Overridden || strings.Join(got.Tags, ",") != "databases,developer-tools" {
		t.Fatalf("cleared record = %+v", got)
	}
	if response := serve(owner.request(http.MethodDelete, packageTaxonomyOverridePath+"/override", "")); response.Code != http.StatusNotFound {
		t.Fatalf("second clear response=%d", response.Code)
	}

	// AC2: exactly one audit event per accepted change, with actor, identity and both tag sets.
	if got := count(events); got != 2 {
		t.Fatalf("audit events = %d, want 2 (set and clear)", got)
	}
	rows, err := h.ApplicationPool().Query(ctx, `SELECT actor_user_id::text, data FROM audit_events WHERE event_type='package.taxonomy.override.changed' ORDER BY occurred_at, id`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	want := []string{
		`{"schemaVersion":1,"kind":"formula","packageIdentity":"homebrew/core/secure-client","beforeTags":["security"],"afterTags":["browsers","communication"],"cleared":false}`,
		`{"schemaVersion":1,"kind":"formula","packageIdentity":"homebrew/core/secure-client","beforeTags":["browsers","communication"],"afterTags":["databases","developer-tools"],"cleared":true}`,
	}
	for index := 0; rows.Next(); index++ {
		var actor string
		var data []byte
		if err := rows.Scan(&actor, &data); err != nil {
			t.Fatal(err)
		}
		var got, expected any
		if actor != owner.userID || json.Unmarshal(data, &got) != nil || json.Unmarshal([]byte(want[index]), &expected) != nil || !packageTaxonomyJSONEqual(got, expected) {
			t.Fatalf("audit event %d actor=%s data=%s", index, actor, data)
		}
	}
}

func packageTaxonomyJSONEqual(a, b any) bool {
	left, _ := json.Marshal(a)
	right, _ := json.Marshal(b)
	return bytes.Equal(left, right)
}

func seedPackageTaxonomyConcurrencyFixture(ctx context.Context, t *testing.T, h *testdb.Harness) (*packagetaxonomy.Service, packagetaxonomy.PackageRef) {
	t.Helper()
	service := packagetaxonomy.NewService(h.ApplicationPool())
	metadata := packagetaxonomy.PackageMetadata{Kind: "formula", TapKey: "homebrew/core", Token: "secure-client", Description: "Security administration tool", Homepage: "https://example.test/secure-client"}
	if err := service.Upsert(ctx, metadata); err != nil {
		t.Fatal(err)
	}
	return service, packagetaxonomy.PackageRef{Kind: "formula", TapKey: "homebrew/core", Token: "secure-client"}
}

// A single-package read must run on the authorised transaction's connection:
// with a one-connection pool, re-acquiring from the pool never returns.
func TestPackageTaxonomyOverrideReadUsesTheAuthorizedTransaction(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	source, err := dbschema.Source()
	if err != nil {
		t.Fatal(err)
	}
	h := testdb.StartWithSchema(t, source)
	_, ref := seedPackageTaxonomyConcurrencyFixture(ctx, t, h)
	owner, _ := seedOwnerEnrollmentSession(ctx, t, h, "owner")
	config := h.ApplicationPool().Config().Copy()
	config.MaxConns, config.MinConns = 1, 0
	small, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	defer small.Close()
	readCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	record, err := packagetaxonomy.NewService(small).ReadForOwner(readCtx, owner, ref)
	if err != nil || strings.Join(record.EffectiveTags, ",") != "security" {
		t.Fatalf("read on a one-connection pool = %+v, %v", record, err)
	}
}

// Two writers of one package serialise on the catalogue row, and the second
// reads the override only after the first has committed, so its receipt and
// audit event describe the state it actually replaced.
func TestPackageTaxonomyOverrideConcurrentWritersSeeTheCommittedState(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	source, err := dbschema.Source()
	if err != nil {
		t.Fatal(err)
	}
	h := testdb.StartWithSchema(t, source)
	service, ref := seedPackageTaxonomyConcurrencyFixture(ctx, t, h)
	owner, _ := seedOwnerEnrollmentSession(ctx, t, h, "owner")

	first, err := h.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer first.Rollback(ctx) //nolint:errcheck // rolled back only when the test fails early
	if _, err := first.Exec(ctx, `SELECT 1 FROM package_taxonomy_catalogue WHERE (package_kind,tap_key,token)=($1,$2,$3) FOR UPDATE`, ref.Kind, ref.TapKey, ref.Token); err != nil {
		t.Fatal(err)
	}
	type result struct {
		change packagetaxonomy.OverrideChange
		err    error
	}
	done := make(chan result, 1)
	go func() {
		change, err := service.SetOverrideForOwner(ctx, owner, ref, []string{"communication"})
		done <- result{change, err}
	}()
	// Wait until the second writer is blocked on the catalogue lock.
	deadline := time.Now().Add(20 * time.Second)
	for {
		var waiting int
		if err := h.AdminPool().QueryRow(ctx, `SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() AND wait_event_type='Lock' AND query ILIKE '%package_taxonomy_catalogue%'`).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting > 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the second writer never blocked on the catalogue lock")
		}
		time.Sleep(50 * time.Millisecond)
	}
	// The first writer sets its override and commits while the second waits.
	if _, err := first.Exec(ctx, `INSERT INTO package_taxonomy_overrides(package_kind,tap_key,token,operator_tags,updated_at) VALUES($1,$2,$3,ARRAY['browsers'],clock_timestamp())`, ref.Kind, ref.TapKey, ref.Token); err != nil {
		t.Fatal(err)
	}
	if err := first.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	got := <-done
	if got.err != nil || strings.Join(got.change.Before, ",") != "browsers" || strings.Join(got.change.After, ",") != "communication" {
		t.Fatalf("second writer receipt = %+v, %v; want before=browsers after=communication", got.change, got.err)
	}
	var data string
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT data::text FROM audit_events WHERE event_type='package.taxonomy.override.changed'`).Scan(&data); err != nil || !strings.Contains(data, `"beforeTags": ["browsers"]`) {
		t.Fatalf("audit data = %s, %v; want beforeTags [browsers]", data, err)
	}
}

// A package absent from the catalogue is a missing resource (404), not a
// dependency failure (503), on the single-package read.
func TestPackageTaxonomyOverrideReadOfAbsentPackageIsNotFound(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	source, err := dbschema.Source()
	if err != nil {
		t.Fatal(err)
	}
	h := testdb.StartWithSchema(t, source)
	owner := seedPackageTaxonomyOverrideActor(ctx, t, h, "owner", 0x61)
	service := packagetaxonomy.NewService(h.ApplicationPool())
	router := chi.NewRouter()
	if err := MountPackageTaxonomyRoutes(router, PackageTaxonomyRoutesConfig{
		Sessions: auth.NewStore(h.ApplicationPool()), Reads: service, Writes: service,
		ExpectedOrigin: packageTaxonomyOverrideTestOrigin, ResponseBytes: 4096,
	}); err != nil {
		t.Fatal(err)
	}
	response := httptest.NewRecorder()
	router.ServeHTTP(response, owner.request(http.MethodGet, packageTaxonomyOverridePath, ""))
	if response.Code != http.StatusNotFound {
		t.Fatalf("absent package GET = %d body=%s, want 404", response.Code, response.Body.String())
	}
}

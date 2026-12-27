package httpapi

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auditexport"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
)

// The catalogue and taxonomy events were admitted by the database constraint
// (migrations 143 and 144) and written by their services, but absent from the
// timeline vocabulary, so the filter and the window export refused them (#1512).
func TestAuditTimelineAndWindowExportServeCatalogueAndTaxonomyEventsPostgres(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := startQ1SchemaHarness(t)
	pool := harness.ApplicationPool()
	actor, session, item, revision, previous := uuid.New(), uuid.New(), uuid.New(), uuid.New(), uuid.New()
	at := time.Now().UTC().Add(-time.Minute).Truncate(time.Microsecond)
	if _, err := pool.Exec(ctx, `WITH person AS (INSERT INTO users(id,state,created_at,display_name,display_name_source,display_name_updated_at) VALUES($1,'active',$2,'Fixture Auditor','scim',$2) RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,'owner',false FROM person`, actor, at); err != nil {
		t.Fatal(err)
	}
	digest := make([]byte, 32)
	for i := range digest {
		digest[i] = byte(i + 1)
	}
	catalogue := func(fact audit.MDMPackageCatalogue) audit.Entry {
		fact.Actor, fact.Session, fact.Item, fact.At = actor, session, item, at
		entry, err := audit.NewMDMPackageCatalogue(fact)
		if err != nil {
			t.Fatal(err)
		}
		return entry
	}
	taxonomy, err := audit.NewPackageTaxonomyOverrideChanged(audit.PackageTaxonomyOverrideFact{Actor: actor, Kind: "cask", Token: "example-cask", Before: []string{"browser"}, After: []string{"editor"}, At: at})
	if err != nil {
		t.Fatal(err)
	}
	entries := []audit.Entry{
		catalogue(audit.MDMPackageCatalogue{Event: audit.MDMPackageCatalogueItemCreated, InstallerIdentifier: "com.example.installer", PublisherTeamID: "ABCDE12345", TargetBundleIdentifier: "com.example.app"}),
		catalogue(audit.MDMPackageCatalogue{Event: audit.MDMPackageCatalogueRevisionAdmitted, Revision: revision, RevisionNumber: 1, PackageSize: 4096, PackageSHA256: digest}),
		catalogue(audit.MDMPackageCatalogue{Event: audit.MDMPackageCatalogueRevisionRefused, Reason: "signature"}),
		catalogue(audit.MDMPackageCatalogue{Event: audit.MDMPackageCatalogueRevisionApproved, Revision: revision, PackageSHA256: digest}),
		catalogue(audit.MDMPackageCatalogue{Event: audit.MDMPackageCatalogueRevisionPromoted, Revision: revision, PreviousRevision: previous, PackageSHA256: digest}),
		taxonomy,
	}
	want := []string{
		string(audit.MDMPackageCatalogueItemCreated), string(audit.MDMPackageCatalogueRevisionAdmitted), string(audit.MDMPackageCatalogueRevisionRefused),
		string(audit.MDMPackageCatalogueRevisionApproved), string(audit.MDMPackageCatalogueRevisionPromoted), string(audit.PackageTaxonomyOverrideChanged),
	}
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if err := audit.NewPostgresAppender().Append(ctx, tx, entry); err != nil {
			t.Fatalf("store synthetic event: %v", err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	service, err := auditexport.NewService(pool)
	if err != nil {
		t.Fatal(err)
	}
	sessions := &auditExportSessionStub{userID: actor.String()}
	router := chi.NewRouter()
	if err := MountAuditExportRoutes(router, &AuditExportRoutesConfig{Sessions: sessions, Service: service, ExpectedOrigin: ownerOperationTestOrigin}); err != nil {
		t.Fatal(err)
	}
	get := func(values url.Values) auditexport.TimelinePage {
		t.Helper()
		target := "/api/v1/audit-events/timeline"
		if len(values) > 0 {
			target += "?" + values.Encode()
		}
		request := httptest.NewRequest(http.MethodGet, target, nil)
		request.Header.Set("Sec-Fetch-Site", "same-origin")
		request.Header.Set("Sec-Fetch-Mode", "cors")
		request.Header.Set("X-CSRF-Token", "test-csrf-token")
		request.AddCookie(&http.Cookie{Name: "__Host-brewmdm-csrf", Value: "test-csrf-token", Path: "/", Secure: true, SameSite: http.SameSiteStrictMode}) // #nosec G124 -- intentional double-submit cookie.
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		if response.Code != http.StatusOK {
			t.Fatalf("timeline %v: HTTP %d %s", values, response.Code, response.Body.String())
		}
		if sessions.capability != authz.AuditRead {
			t.Fatalf("timeline authority = %q, want %q", sessions.capability, authz.AuditRead)
		}
		if strings.Contains(response.Body.String(), "com.example.installer") || strings.Contains(response.Body.String(), "ABCDE12345") || strings.Contains(response.Body.String(), "example-cask") || strings.Contains(response.Body.String(), "synthetic-hidden") {
			t.Fatalf("timeline discloses event data: %s", response.Body.String())
		}
		var page auditexport.TimelinePage
		if err := json.Unmarshal(response.Body.Bytes(), &page); err != nil {
			t.Fatal(err)
		}
		return page
	}
	names := func(page auditexport.TimelinePage) []string {
		var out []string
		for _, item := range page.Items {
			out = append(out, item.EventType)
		}
		slices.Sort(out)
		return out
	}
	sorted := slices.Clone(want)
	slices.Sort(sorted)

	// Each name is selectable on its own, and the unfiltered read returns them all.
	for _, name := range want {
		if got := names(get(url.Values{"eventNames": {name}})); !slices.Equal(got, []string{name}) {
			t.Fatalf("filter %s returned %v", name, got)
		}
	}
	if got := names(get(url.Values{})); !slices.Equal(got, sorted) {
		t.Fatalf("unfiltered timeline = %v, want %v", got, sorted)
	}
	if got := names(get(url.Values{"category": {"mdm"}})); len(got) != 5 {
		t.Fatalf("mdm category = %v", got)
	}
	packagePage := get(url.Values{"category": {"package"}})
	if got := names(packagePage); !slices.Equal(got, []string{string(audit.PackageTaxonomyOverrideChanged)}) {
		t.Fatalf("package category = %v", got)
	}
	projected, err := json.Marshal(packagePage.Items[0])
	if err != nil || !strings.Contains(string(projected), `"changes":{"before":["browser"],"after":["editor"]}`) {
		t.Fatalf("recorded changes missing from projected event: %s, %v", projected, err)
	}
	if got := names(get(url.Values{"q": {"package catalogue"}})); len(got) != 5 {
		t.Fatalf("search = %v", got)
	}

	peopleRequest := httptest.NewRequest(http.MethodGet, "/api/v1/audit-events/people?q=fixture+aud", nil)
	peopleRequest.Header.Set("Sec-Fetch-Site", "same-origin")
	peopleRequest.Header.Set("Sec-Fetch-Mode", "cors")
	peopleRequest.Header.Set("X-CSRF-Token", "test-csrf-token")
	peopleRequest.AddCookie(&http.Cookie{Name: "__Host-brewmdm-csrf", Value: "test-csrf-token", Path: "/", Secure: true, SameSite: http.SameSiteStrictMode}) // #nosec G124 -- intentional double-submit cookie.
	peopleResponse := httptest.NewRecorder()
	router.ServeHTTP(peopleResponse, peopleRequest)
	if peopleResponse.Code != http.StatusOK || sessions.capability != authz.AuditRead || peopleResponse.Header().Get("Cache-Control") != "no-store" ||
		!strings.Contains(peopleResponse.Body.String(), `"name":"Fixture Auditor"`) || strings.Contains(peopleResponse.Body.String(), "email") {
		t.Fatalf("audit picker HTTP %d, capability %q, body %s", peopleResponse.Code, sessions.capability, peopleResponse.Body.String())
	}

	selected := get(nil).Items[0]
	exact := get(url.Values{"eventId": {selected.ID}})
	if len(exact.Items) != 1 || exact.Items[0].ID != selected.ID || exact.Items[0].EventType != selected.EventType || exact.WindowToken != "" || exact.NextCursor != "" || exact.HasMore {
		t.Fatalf("exact timeline selection for %s = %+v", selected.ID, exact)
	}
	if absent := get(url.Values{"eventId": {uuid.NewString()}}); len(absent.Items) != 0 || absent.WindowToken != "" {
		t.Fatalf("unknown exact event returned %+v", absent)
	}

	// Post the current filters and token to the served export, then compare the
	// artifact rows with the dated timeline that issued the token.
	until := at.Add(time.Second)
	window := get(url.Values{
		"eventNames": {strings.Join(want, ",")}, "actor": {actor.String()},
		"from": {at.Format(time.RFC3339Nano)}, "until": {until.Format(time.RFC3339Nano)},
	})
	if window.WindowToken == "" || !slices.Equal(names(window), sorted) {
		t.Fatal("dated filter lost catalogue or taxonomy events or its window token")
	}
	input, err := json.Marshal(map[string]any{
		"format": auditexport.JSON,
		"scope":  auditexport.Scope{EventTypes: want, ActorID: actor.String(), From: &at, Until: &until, WindowToken: window.WindowToken},
	})
	if err != nil {
		t.Fatal(err)
	}
	request := ownerOperationRequest(http.MethodPost, "/api/v1/audit-events/export", string(input), []byte("fixture-session"), []byte("fixture-csrf"))
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusCreated || sessions.capability != authz.AuditExport || response.Header().Get("Content-Type") != "application/json" {
		t.Fatalf("window export: HTTP %d, capability %q, content type %q", response.Code, sessions.capability, response.Header().Get("Content-Type"))
	}
	var artifact struct {
		Scope          auditexport.Scope
		RowCount       int
		Truncated      bool
		EvidenceDigest string
		Rows           []auditexport.Event
	}
	if err := json.Unmarshal(response.Body.Bytes(), &artifact); err != nil {
		t.Fatal(err)
	}
	if artifact.RowCount != len(want) || len(artifact.Rows) != len(want) || artifact.Truncated {
		t.Fatalf("export rows=%d decoded=%d truncated=%t", artifact.RowCount, len(artifact.Rows), artifact.Truncated)
	}
	for i, row := range artifact.Rows {
		visible := window.Items[i]
		if row.ID != visible.ID || row.EventType != visible.EventType || row.Names != visible.Names || row.ActorUserName != "Fixture Auditor" {
			t.Fatalf("export row %d did not preserve the visible event identity and names", i)
		}
	}
	if scope := artifact.Scope; scope.From == nil || !scope.From.Equal(at) || scope.Until == nil || !scope.Until.Equal(until) ||
		scope.ActorID != actor.String() || !slices.Equal(scope.EventTypes, sorted) || scope.WindowToken != window.WindowToken ||
		artifact.EvidenceDigest == "" || artifact.EvidenceDigest != response.Header().Get("X-BrewMDM-Audit-Evidence-Digest") {
		t.Fatal("export did not disclose the applied filters and evidence digest")
	}

	// An event still on disk but displaced from the timeline window cannot be
	// read by ID. The selection follows timeline visibility, not raw retention.
	if _, err := pool.Exec(ctx, `INSERT INTO audit_events (event_type, actor_user_id, subject_id, occurred_at, data)
		SELECT 'user.authenticated', $1::uuid, $1::uuid, $2::timestamptz + n * interval '1 microsecond', '{}'::jsonb
		FROM generate_series(1, $3::int) AS n`, actor, at.Add(time.Second), auditexport.TimelineWindowSize); err != nil {
		t.Fatal(err)
	}
	if displaced := get(url.Values{"eventId": {selected.ID}}); len(displaced.Items) != 0 || displaced.WindowToken != "" {
		t.Fatalf("event outside the current window returned %+v", displaced)
	}
	dated := get(url.Values{"eventId": {selected.ID}, "until": {at.Add(time.Second).Format(time.RFC3339Nano)}})
	if len(dated.Items) != 1 || dated.Items[0].ID != selected.ID || dated.WindowToken != "" {
		t.Fatalf("event in the requested dated window = %+v", dated)
	}

	setting, err := audit.NewRuntimeSettingChanged(audit.RuntimeSettingChangeFact{
		Actor: actor, Session: session, Key: "fixture.policy", Revision: 1, At: at.Add(2 * time.Second),
		Before: json.RawMessage(`[{"password":"synthetic-hidden","enabled":false}]`),
		After:  json.RawMessage(`[{"password":"synthetic-hidden","enabled":true}]`),
	})
	if err != nil {
		t.Fatal(err)
	}
	tx, err = pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := audit.NewPostgresAppender().Append(ctx, tx, setting); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	changes := get(url.Values{"eventNames": {string(audit.RuntimeSettingChanged)}})
	if len(changes.Items) != 1 {
		t.Fatalf("setting change count = %d", len(changes.Items))
	}
	masked, err := json.Marshal(changes.Items[0])
	if err != nil || !strings.Contains(string(masked), `"before":[{"enabled":false,"password":"[redacted]"}]`) ||
		!strings.Contains(string(masked), `"after":[{"enabled":true,"password":"[redacted]"}]`) {
		t.Fatalf("setting detail did not retain and mask both values: %s, %v", masked, err)
	}
}

func TestAuditTimelineProjectsOnlyRetainedRevisionPairsPostgres(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	pool := startQ1SchemaHarness(t).ApplicationPool()
	actor, session, credential := uuid.New(), uuid.New(), uuid.New()
	at := time.Now().UTC().Truncate(time.Microsecond)
	if _, err := pool.Exec(ctx, `WITH person AS (INSERT INTO users(id,state,created_at) VALUES($1,'active',$2) RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,'owner',false FROM person`, actor, at); err != nil {
		t.Fatal(err)
	}
	item, firstItem, brewfile := uuid.New(), uuid.New(), uuid.New()
	previous, revision, unpaired := uuid.New(), uuid.New(), uuid.New()
	const packageName, brewfileName = "Fixture signed package", "Fixture Brewfile"
	const source = `brew "fixture-source-only"`
	packageDigest := sha256.Sum256([]byte("synthetic package content"))
	sourceDigest := sha256.Sum256([]byte(source))
	if _, err := pool.Exec(ctx, `INSERT INTO mdm_package_catalogue_items
		(id,display_name,installer_identifier,publisher_team_id,target_bundle_identifier,target_version_field,created_by_user_id,created_at)
		VALUES ($1,$2,'com.example.fixture-installer','ABCDE12345','com.example.fixture-app','CFBundleVersion',$3,$4)`, item, packageName, actor, at); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO brewfiles (id,name,source,source_digest,created_by_user_id,created_at,updated_at)
		VALUES ($1,$2,$3,$4,$5,$6,$6)`, brewfile, brewfileName, []byte(source), sourceDigest[:], actor, at); err != nil {
		t.Fatal(err)
	}
	// A missing catalogue record must not pick up the name of a different
	// object type, even if the independently allocated identifiers match.
	if _, err := pool.Exec(ctx, `INSERT INTO managed_endpoints
		(id,name,endpoint_update_variant,status,enrollment_approving_owner_user_id,created_at,platform,homebrew_prefix)
		VALUES ($1,'Unrelated fixture device','test','active',$2,$3,'macos','/opt/homebrew')`, firstItem, actor, at); err != nil {
		t.Fatal(err)
	}
	catalogue := func(kind audit.FoundationEventName, subject, before, after uuid.UUID) audit.Entry {
		t.Helper()
		entry, err := audit.NewMDMPackageCatalogue(audit.MDMPackageCatalogue{
			Event: kind, Actor: actor, Session: session, Item: subject, At: at,
			Revision: after, PreviousRevision: before, PackageSHA256: packageDigest[:],
		})
		if err != nil {
			t.Fatal(err)
		}
		return entry
	}
	revised, err := audit.NewAgentBrewfileSourceRevised(actor, credential, brewfile, 17, 18, sourceDigest)
	if err != nil {
		t.Fatal(err)
	}
	promoted, approved := audit.MDMPackageCatalogueRevisionPromoted, audit.MDMPackageCatalogueRevisionApproved
	cases := []struct {
		name    string
		kind    audit.FoundationEventName
		subject uuid.UUID
		entry   audit.Entry
		changes map[string]string // JSON member values, not their display text.
	}{
		{"replacement promotion", promoted, item, catalogue(promoted, item, previous, revision),
			map[string]string{"field": `"Package revision ID"`, "before": strconv.Quote(previous.String()), "after": strconv.Quote(revision.String())}},
		{"Brewfile source revision", audit.BrewfileSourceRevised, brewfile, revised,
			map[string]string{"field": `"Brewfile source revision"`, "before": `17`, "after": `18`}},
		{"first promotion", promoted, firstItem, catalogue(promoted, firstItem, uuid.Nil, unpaired), nil},
		{"approval", approved, firstItem, catalogue(approved, firstItem, uuid.Nil, unpaired), nil},
	}
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	appender := audit.NewPostgresAppender()
	for _, tc := range cases {
		if err := appender.Append(ctx, tx, tc.entry); err != nil {
			t.Fatalf("append %s: %v", tc.name, err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	service, err := auditexport.NewService(pool)
	if err != nil {
		t.Fatal(err)
	}
	sessions := &auditExportSessionStub{userID: actor.String()}
	router := chi.NewRouter()
	if err := MountAuditExportRoutes(router, &AuditExportRoutesConfig{Sessions: sessions, Service: service, ExpectedOrigin: ownerOperationTestOrigin}); err != nil {
		t.Fatal(err)
	}
	eventNames := []string{string(promoted), string(approved), string(audit.BrewfileSourceRevised)}
	query := url.Values{"eventNames": {strings.Join(eventNames, ",")}, "actor": {actor.String()}}
	request := ownerOperationRequest(http.MethodGet, "/api/v1/audit-events/timeline?"+query.Encode(), "", []byte("fixture-session"), []byte("fixture-csrf"))
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusOK || sessions.capability != authz.AuditRead {
		t.Fatalf("timeline HTTP %d, capability %q; want 200 and %q", response.Code, sessions.capability, authz.AuditRead)
	}
	for _, forbidden := range []string{
		`"data"`, `"packageSha256"`, `"sourceDigest"`, `"sessionId"`, `"agentCredentialId"`,
		"fixture-source-only", "com.example.fixture-installer", "ABCDE12345",
		hex.EncodeToString(packageDigest[:]), hex.EncodeToString(sourceDigest[:]), session.String(), credential.String(), unpaired.String(),
	} {
		if strings.Contains(response.Body.String(), forbidden) {
			t.Fatal("timeline disclosed non-projected audit data")
		}
	}
	var page struct {
		WindowToken string `json:"windowToken"`
		Items       []struct {
			ID          string          `json:"id"`
			Kind        string          `json:"eventType"`
			Subject     string          `json:"subjectId"`
			SubjectName string          `json:"subjectName"`
			SubjectKind string          `json:"subjectKind"`
			Changes     json.RawMessage `json:"changes"`
		} `json:"items"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &page); err != nil {
		t.Fatal(err)
	}
	if len(page.Items) != len(cases) {
		t.Fatalf("timeline returned %d rows, want %d", len(page.Items), len(cases))
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			for _, row := range page.Items {
				if row.Kind != string(tc.kind) || row.Subject != tc.subject.String() {
					continue
				}
				var wantName, wantKind string
				switch tc.subject {
				case item:
					wantName, wantKind = packageName, "signed-package"
				case brewfile:
					wantName, wantKind = brewfileName, "brewfile"
				}
				if row.SubjectName != wantName || row.SubjectKind != wantKind {
					t.Errorf("object subject = (%q, %q), want (%q, %q)", row.SubjectName, row.SubjectKind, wantName, wantKind)
				}
				if tc.changes == nil {
					if row.Changes != nil {
						t.Fatal("changes must be omitted when a before/after pair is unavailable")
					}
					return
				}
				if row.Changes == nil {
					t.Fatal("retained revision pair missing from timeline changes")
				}
				var changes map[string]json.RawMessage
				if err := json.Unmarshal(row.Changes, &changes); err != nil || len(changes) != len(tc.changes) {
					t.Fatal("changes must contain exactly field, before and after")
				}
				for key, want := range tc.changes {
					if string(changes[key]) != want {
						t.Errorf("changes.%s did not match the recorded revision projection", key)
					}
				}
				return
			}
			t.Fatal("retained event missing from timeline")
		})
	}
	input, err := json.Marshal(map[string]any{
		"format": auditexport.JSON,
		"scope":  auditexport.Scope{EventTypes: eventNames, ActorID: actor.String(), WindowToken: page.WindowToken},
	})
	if err != nil {
		t.Fatal(err)
	}
	exportResponse := httptest.NewRecorder()
	router.ServeHTTP(exportResponse, ownerOperationRequest(http.MethodPost, "/api/v1/audit-events/export", string(input), []byte("fixture-session"), []byte("fixture-csrf")))
	if exportResponse.Code != http.StatusCreated || sessions.capability != authz.AuditExport {
		t.Fatalf("export HTTP %d, capability %q; want 201 and %q", exportResponse.Code, sessions.capability, authz.AuditExport)
	}
	var artifact struct {
		Rows []auditexport.Event
	}
	if err := json.Unmarshal(exportResponse.Body.Bytes(), &artifact); err != nil {
		t.Fatal(err)
	}
	if len(artifact.Rows) != len(page.Items) {
		t.Fatalf("current export has %d rows, timeline has %d", len(artifact.Rows), len(page.Items))
	}
	for i, row := range artifact.Rows {
		visible := page.Items[i]
		if row.ID != visible.ID || row.SubjectName != visible.SubjectName || row.SubjectKind != visible.SubjectKind {
			t.Errorf("export row %d did not preserve the timeline ID and subject projection", i)
		}
	}
}

package mdmreadsuite

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/appinstall"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue/flatpkg/flatpkgtest"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

type catalogueCaller struct{ token, csrf []byte }

type catalogueRouteFixture struct {
	ctx      context.Context
	h        *testdb.Harness
	router   http.Handler
	admin    catalogueCaller
	operator catalogueCaller
	auditor  catalogueCaller
	signer   *flatpkgtest.Authority
	service  *pkgcatalogue.Service
}

func newCatalogueRouteFixture(t *testing.T) catalogueRouteFixture {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	t.Cleanup(cancel)
	h := startMDMDeclarationSyncHarness(t)
	caller := func(role string, seed byte) catalogueCaller {
		c := catalogueCaller{token: bytes.Repeat([]byte{seed}, 32), csrf: bytes.Repeat([]byte{seed + 1}, 32)}
		user, sid := uuid.NewString(), uuid.NewString()
		tokenDigest := profileRemovalHTTPDigest("brewmdm.session-token/v1", c.token)
		csrfDigest := profileRemovalHTTPDigest("brewmdm.session-csrf/v1", c.csrf)
		for _, statement := range []struct {
			sql  string
			args []any
		}{
			{`WITH person AS (INSERT INTO users(id,state) VALUES($1,'active') RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,$2,false FROM person`, []any{user, role}},
			{`INSERT INTO sessions(id,user_id,scope,token_digest,csrf_digest,fresh_at,last_seen_at,idle_expires_at,absolute_expires_at) VALUES($1,$2,'general',$3,$4,clock_timestamp(),clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp()+interval '1 hour')`, []any{sid, user, tokenDigest[:], csrfDigest[:]}},
		} {
			if _, err := h.MigrationPool().Exec(ctx, statement.sql, statement.args...); err != nil {
				t.Fatal(err)
			}
		}
		testdb.SignIn(ctx, t, h.MigrationPool(), sid)
		return c
	}
	signer, err := flatpkgtest.NewAuthority(flatpkgtest.AuthorityOptions{})
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	// #nosec G302 -- a directory needs its search bit; the store refuses group or world write.
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	store, err := pkgcatalogue.NewStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	service, err := pkgcatalogue.NewService(h.ApplicationPool())
	if err != nil {
		t.Fatal(err)
	}
	if err := service.EnableAdmission(store, signer.Policy()); err != nil {
		t.Fatal(err)
	}
	router := chi.NewRouter()
	if err := httpapi.MountMDMPackageCatalogueRoutes(router, httpapi.MDMPackageCatalogueRoutesConfig{Sessions: auth.NewStore(h.ApplicationPool()), Service: service, ExpectedOrigin: ownerEnrollmentTestOrigin}); err != nil {
		t.Fatal(err)
	}
	return catalogueRouteFixture{ctx: ctx, h: h, router: router, admin: caller("admin", 0x61), operator: caller("operator", 0x41), auditor: caller("auditor", 0x51), signer: signer, service: service}
}

// author is the least role that may post to a catalogue path: an Admin adds,
// approves and promotes packages, and an Operator does the rest.
func (f catalogueRouteFixture) author(path string) catalogueCaller {
	if strings.HasSuffix(path, "/items") || strings.HasSuffix(path, "/approval") || strings.HasSuffix(path, "/promotion") {
		return f.admin
	}
	return f.operator
}

func (f catalogueRouteFixture) do(c catalogueCaller, method, path, contentType string, body []byte, mutate func(*http.Request)) *httptest.ResponseRecorder {
	var buffer *bytes.Buffer
	if body != nil {
		buffer = bytes.NewBuffer(body)
	}
	request := ownerLogRequestWithCredentials(method, path, buffer, c.token, c.csrf)
	request.Header.Set("Sec-Fetch-Site", "same-origin")
	request.Header.Set("Sec-Fetch-Mode", "cors")
	if method != http.MethodGet {
		request.Header.Set("Origin", ownerEnrollmentTestOrigin)
		request.Header.Set("Content-Type", contentType)
	}
	if mutate != nil {
		mutate(request)
	}
	response := httptest.NewRecorder()
	f.router.ServeHTTP(response, request)
	return response
}

func decodeBody[T any](t *testing.T, response *httptest.ResponseRecorder) T {
	t.Helper()
	var out T
	if err := json.Unmarshal(response.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode %s: %v", response.Body.String(), err)
	}
	return out
}

// AC1/AC2 through the API the console calls: an Admin adds an item,
// uploads a signed package, reads back the exact accepted bytes, is refused a
// tampered one, and approves and promotes the revision. A session without
// software.manage can read but not change anything.
func TestMDMPackageCatalogueRoutesAdmitServeApproveAndPromote(t *testing.T) {
	t.Parallel()
	f := newCatalogueRouteFixture(t)
	itemBody := []byte(`{"displayName":"Example Tool","installerIdentifier":"com.example.tool.pkg","publisherTeamId":"` + flatpkgtest.DefaultTeam + `","targetBundleIdentifier":"com.example.tool","targetVersionField":"CFBundleShortVersionString"}`)
	if response := f.do(f.auditor, http.MethodPost, "/api/v1/mdm/package-catalogue/items", "application/json", itemBody, nil); response.Code != http.StatusForbidden {
		t.Fatalf("auditor create = %d %s, want 403", response.Code, response.Body.String())
	}
	created := f.do(f.admin, http.MethodPost, "/api/v1/mdm/package-catalogue/items", "application/json", itemBody, nil)
	if created.Code != http.StatusCreated {
		t.Fatalf("create = %d %s", created.Code, created.Body.String())
	}
	item := decodeBody[pkgcatalogue.Item](t, created)
	if replay := f.do(f.admin, http.MethodPost, "/api/v1/mdm/package-catalogue/items", "application/json", itemBody, nil); replay.Code != http.StatusOK || decodeBody[pkgcatalogue.Item](t, replay).ID != item.ID {
		t.Fatalf("create replay = %d %s, want 200 with the same item", replay.Code, replay.Body.String())
	}

	raw, layout, err := f.signer.Build(flatpkgtest.Default())
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(raw)
	withDigest := func(d [32]byte) func(*http.Request) {
		return func(r *http.Request) {
			r.Header.Set("Content-Digest", "sha-256=:"+base64.StdEncoding.EncodeToString(d[:])+":")
		}
	}
	revisionsPath := "/api/v1/mdm/package-catalogue/items/" + item.ID + "/revisions"
	if response := f.do(f.auditor, http.MethodPost, revisionsPath, "application/octet-stream", raw, nil); response.Code != http.StatusForbidden {
		t.Fatalf("auditor upload = %d, want 403", response.Code)
	}
	if response := f.do(f.admin, http.MethodPost, revisionsPath, "application/json", raw, nil); response.Code != http.StatusBadRequest {
		t.Fatalf("upload as JSON = %d, want 400", response.Code)
	}
	if response := f.do(f.admin, http.MethodPost, revisionsPath, "application/octet-stream", raw, func(r *http.Request) { r.Header.Del("X-CSRF-Token") }); response.Code != http.StatusUnauthorized {
		t.Fatalf("upload without CSRF = %d, want 401", response.Code)
	}
	// A declared length above the published bound is refused unread.
	if response := f.do(f.admin, http.MethodPost, revisionsPath, "application/octet-stream", raw, func(r *http.Request) { r.ContentLength = 9 << 30 }); response.Code != http.StatusUnprocessableEntity || !strings.Contains(response.Body.String(), `"reason":"size"`) {
		t.Fatalf("oversized declared length = %d %s, want 422 size", response.Code, response.Body.String())
	}
	admitted := f.do(f.admin, http.MethodPost, revisionsPath, "application/octet-stream", raw, withDigest(digest))
	if admitted.Code != http.StatusCreated {
		t.Fatalf("upload = %d %s", admitted.Code, admitted.Body.String())
	}
	revision := decodeBody[pkgcatalogue.Revision](t, admitted)
	if revision.PackageSHA256 != hex.EncodeToString(digest[:]) || revision.PackageSize != int64(len(raw)) || revision.TargetVersion != "1.2.3" || revision.Signer.TeamID != flatpkgtest.DefaultTeam {
		t.Fatalf("revision = %+v", revision)
	}
	if replay := f.do(f.admin, http.MethodPost, revisionsPath, "application/octet-stream", raw, nil); replay.Code != http.StatusOK || decodeBody[pkgcatalogue.Revision](t, replay).ID != revision.ID {
		t.Fatalf("upload replay = %d %s, want 200 with the same revision", replay.Code, replay.Body.String())
	}
	tampered := bytes.Clone(raw)
	tampered[layout.HeapStart+layout.PayloadOffset+1] ^= 0x04
	refused := f.do(f.admin, http.MethodPost, revisionsPath, "application/octet-stream", tampered, withDigest(sha256.Sum256(tampered)))
	if refused.Code != http.StatusUnprocessableEntity || !strings.Contains(refused.Body.String(), `"reason":"integrity"`) || !strings.Contains(refused.Body.String(), `"error":"package-refused"`) {
		t.Fatalf("tampered upload = %d %s, want 422 integrity", refused.Code, refused.Body.String())
	}

	packagePath := revisionsPath + "/" + revision.ID + "/package"
	download := f.do(f.auditor, http.MethodGet, packagePath, "", nil, nil)
	if download.Code != http.StatusOK || !bytes.Equal(download.Body.Bytes(), raw) {
		t.Fatalf("download = %d, %d bytes; want the exact %d accepted bytes", download.Code, download.Body.Len(), len(raw))
	}
	if got := download.Header().Get("Content-Digest"); got != "sha-256=:"+base64.StdEncoding.EncodeToString(digest[:])+":" || download.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("download headers = %v", download.Header())
	}

	approvalPath := revisionsPath + "/" + revision.ID + "/approval"
	digestBody := []byte(`{"packageSha256":"` + revision.PackageSHA256 + `"}`)
	if response := f.do(f.auditor, http.MethodPost, approvalPath, "application/json", digestBody, nil); response.Code != http.StatusForbidden {
		t.Fatalf("auditor approval = %d, want 403", response.Code)
	}
	if response := f.do(f.admin, http.MethodPost, approvalPath, "application/json", []byte(`{"packageSha256":"`+strings.Repeat("0", 64)+`"}`), nil); response.Code != http.StatusConflict {
		t.Fatalf("approval of another digest = %d, want 409", response.Code)
	}
	if response := f.do(f.admin, http.MethodPost, approvalPath, "application/json", digestBody, nil); response.Code != http.StatusOK || decodeBody[pkgcatalogue.Revision](t, response).Approval == nil {
		t.Fatalf("approval = %d %s", response.Code, response.Body.String())
	}
	promoted := f.do(f.admin, http.MethodPost, "/api/v1/mdm/package-catalogue/items/"+item.ID+"/promotion", "application/json", []byte(`{"revisionId":"`+revision.ID+`","packageSha256":"`+revision.PackageSHA256+`"}`), nil)
	if promoted.Code != http.StatusOK {
		t.Fatalf("promotion = %d %s", promoted.Code, promoted.Body.String())
	}
	if active := decodeBody[pkgcatalogue.Item](t, promoted).ActiveRevision; active == nil || active.ID != revision.ID {
		t.Fatalf("active revision = %+v", active)
	}

	detail := f.do(f.auditor, http.MethodGet, "/api/v1/mdm/package-catalogue/items/"+item.ID, "", nil, nil)
	if detail.Code != http.StatusOK {
		t.Fatalf("item read = %d %s", detail.Code, detail.Body.String())
	}
	read := decodeBody[pkgcatalogue.ItemDetail](t, detail)
	if len(read.Revisions) != 1 || !read.Revisions[0].Active || read.Revisions[0].Approval == nil || len(read.Promotions) != 1 {
		t.Fatalf("item detail = %+v", read)
	}
	// The console's fixtures must have the live response's exact shape.
	assertCatalogueFixtureShape(t, detail.Body.Bytes(), "item-detail.json")
	if strings.Contains(detail.Body.String(), "quarantine") || strings.Contains(detail.Body.String(), "/tmp") {
		t.Fatalf("item read discloses storage: %s", detail.Body.String())
	}
	catalogue := f.do(f.auditor, http.MethodGet, "/api/v1/mdm/package-catalogue", "", nil, nil)
	assertCatalogueFixtureShape(t, catalogue.Body.Bytes(), "catalogue.json")
	if body := decodeBody[pkgcatalogue.Catalogue](t, catalogue); catalogue.Code != http.StatusOK || body.Admission.State != "available" || len(body.Items) != 1 || body.Items[0].ActiveRevision == nil {
		t.Fatalf("catalogue = %d %s", catalogue.Code, catalogue.Body.String())
	}
	if response := f.do(f.auditor, http.MethodGet, "/api/v1/mdm/package-catalogue?unexpected=1", "", nil, nil); response.Code != http.StatusBadRequest {
		t.Fatalf("catalogue with a query = %d, want 400", response.Code)
	}
}

func TestMDMPackageCatalogueSearchMatchesBeyondBrowsePage(t *testing.T) {
	t.Parallel()
	f := newCatalogueRouteFixture(t)
	limits, err := adminapi.LimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	// Fill the browse page with earlier rows. The one match is searchable but
	// cannot be found by filtering the unqueried response in the browser.
	if _, err := f.h.MigrationPool().Exec(f.ctx, `
INSERT INTO mdm_package_catalogue_items (id, display_name, installer_identifier, publisher_team_id, target_bundle_identifier, target_version_field, created_by_user_id, created_at)
SELECT gen_random_uuid(), 'Fixture A ' || n, 'org.example.pkg.a' || n, $2, 'org.example.app.a' || n, 'CFBundleShortVersionString', u.id, clock_timestamp()
FROM generate_series(1, $1::int) AS n CROSS JOIN users u JOIN access_assignments a ON a.user_id=u.id WHERE a.role = 'operator'`, limits.PageItems, flatpkgtest.DefaultTeam); err != nil {
		t.Fatal(err)
	}
	itemBody := []byte(`{"displayName":"Fixture Z 100%_ready","installerIdentifier":"org.example.pkg.late","publisherTeamId":"` + flatpkgtest.DefaultTeam + `","targetBundleIdentifier":"org.example.app.last","targetVersionField":"CFBundleShortVersionString"}`)
	const path = "/api/v1/mdm/package-catalogue"
	created := f.do(f.admin, http.MethodPost, path+"/items", "application/json", itemBody, nil)
	if created.Code != http.StatusCreated {
		t.Fatalf("create late item = %d %s", created.Code, created.Body.String())
	}
	item := decodeBody[pkgcatalogue.Item](t, created)

	browse := f.do(f.auditor, http.MethodGet, path, "", nil, nil)
	if browse.Code != http.StatusOK {
		t.Fatalf("browse = %d %s", browse.Code, browse.Body.String())
	}
	page := decodeBody[pkgcatalogue.Catalogue](t, browse)
	if uint64(len(page.Items)) != limits.PageItems || !page.Truncated || slices.ContainsFunc(page.Items, func(row pkgcatalogue.Item) bool { return row.ID == item.ID }) {
		t.Fatalf("browse did not establish a full page that excludes the late item: rows=%d truncated=%v", len(page.Items), page.Truncated)
	}

	for _, query := range []string{"  %_READY  ", "PKG.LATE", "app.last", strings.ToUpper(item.ID)} {
		response := f.do(f.auditor, http.MethodGet, path+"?search="+url.QueryEscape(query), "", nil, nil)
		if response.Code != http.StatusOK {
			t.Fatalf("search %q for a later-page item = %d, want 200", query, response.Code)
		}
		result := decodeBody[pkgcatalogue.Catalogue](t, response)
		if len(result.Items) != 1 || result.Items[0].ID != item.ID || result.Truncated || response.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("search %q = rows %d, truncated %v; want only the late item and no-store", query, len(result.Items), result.Truncated)
		}
	}
	for _, query := range []struct {
		term      string
		rows      uint64
		truncated bool
	}{{"FIXTURE", limits.PageItems, true}, {"absent-fixture", 0, false}} {
		response := f.do(f.auditor, http.MethodGet, path+"?search="+query.term, "", nil, nil)
		if response.Code != http.StatusOK {
			t.Fatalf("search %q = %d", query.term, response.Code)
		}
		result := decodeBody[pkgcatalogue.Catalogue](t, response)
		if uint64(len(result.Items)) != query.rows || result.Truncated != query.truncated {
			t.Fatalf("search %q = rows %d, truncated %v; want %d, %v", query.term, len(result.Items), result.Truncated, query.rows, query.truncated)
		}
	}
	if response := f.do(f.auditor, http.MethodGet, path+"?search=late", "", nil, func(r *http.Request) { r.Header.Del("X-CSRF-Token") }); response.Code != http.StatusUnauthorized {
		t.Fatalf("search without CSRF = %d, want 401", response.Code)
	}
	overLimitBytes, err := strconv.Atoi(strconv.FormatUint(limits.CursorUTF8Bytes+1, 10))
	if err != nil {
		t.Fatalf("over-limit search fixture size: %v", err)
	}
	for _, query := range []string{"search=late&search=last", "search=late&unexpected=1", "search=late&malformed=%", "search=%00", "search=%FF", "search=" + strings.Repeat("a", overLimitBytes)} {
		if response := f.do(f.auditor, http.MethodGet, path+"?"+query, "", nil, nil); response.Code != http.StatusBadRequest {
			t.Fatalf("invalid catalogue query = %d, want 400", response.Code)
		}
	}
	if detail := f.do(f.auditor, http.MethodGet, path+"/items/"+item.ID, "", nil, nil); detail.Code != http.StatusOK || decodeBody[pkgcatalogue.ItemDetail](t, detail).Item.ID != item.ID {
		t.Fatalf("the later-page search result cannot be opened: %d", detail.Code)
	}
}

// jsonShape lists every key path of a JSON value with its JSON type; array
// elements share one path. Values are ignored.
func jsonShape(t *testing.T, raw []byte) []string {
	t.Helper()
	var value any
	if err := json.Unmarshal(raw, &value); err != nil {
		t.Fatal(err)
	}
	set := map[string]bool{}
	var walk func(string, any)
	walk = func(path string, v any) {
		switch typed := v.(type) {
		case map[string]any:
			set[path+":object"] = true
			for key, child := range typed {
				walk(path+"."+key, child)
			}
		case []any:
			set[path+":array"] = true
			for _, child := range typed {
				walk(path+"[]", child)
			}
		case string:
			set[path+":string"] = true
		case float64:
			set[path+":number"] = true
		case bool:
			set[path+":boolean"] = true
		case nil:
			set[path+":null"] = true
		}
	}
	walk("", value)
	out := make([]string, 0, len(set))
	for key := range set {
		// A nullable field shows as null in one response and typed in
		// another; keep null only where no typed value was seen.
		if path, ok := strings.CutSuffix(key, ":null"); ok && slices.ContainsFunc(slices.Collect(maps.Keys(set)), func(other string) bool {
			return other != key && strings.HasPrefix(other, path+":")
		}) {
			continue
		}
		out = append(out, key)
	}
	slices.Sort(out)
	return out
}

// assertCatalogueFixtureShape keeps the console fixture in step with the
// server: the same key paths and JSON types as the live response.
func assertCatalogueFixtureShape(t *testing.T, live []byte, name string) {
	t.Helper()
	fixture, err := os.ReadFile("../../testdata/mdm-package-catalogue/" + name) // #nosec G304 -- fixed repository fixture names.
	if err != nil {
		t.Fatal(err)
	}
	if got, want := jsonShape(t, live), jsonShape(t, fixture); !slices.Equal(got, want) {
		t.Fatalf("%s shape differs from the live response:\nlive:    %v\nfixture: %v", name, got, want)
	}
}

// AC4/AC5 through the API the console calls: an operator assigns an item to a
// group, reads the assignment and its per-enrolment status, and withdraws it.
// Without a device-facing package origin (as in production today) the status
// says delivery is unavailable and reconciliation is 503, so nothing queues.
func TestMDMPackageCatalogueAssignmentRoutesAssignReadAndStayDark(t *testing.T) {
	t.Parallel()
	f := newCatalogueRouteFixture(t)
	itemBody := []byte(`{"displayName":"Example Tool","installerIdentifier":"com.example.tool.pkg","publisherTeamId":"` + flatpkgtest.DefaultTeam + `","targetBundleIdentifier":"com.example.tool","targetVersionField":"CFBundleShortVersionString"}`)
	created := f.do(f.admin, http.MethodPost, "/api/v1/mdm/package-catalogue/items", "application/json", itemBody, nil)
	if created.Code != http.StatusCreated {
		t.Fatalf("create = %d %s", created.Code, created.Body.String())
	}
	item := decodeBody[pkgcatalogue.Item](t, created)
	var owner uuid.UUID
	if err := f.h.MigrationPool().QueryRow(f.ctx, `SELECT id FROM users ORDER BY id LIMIT 1`).Scan(&owner); err != nil {
		t.Fatal(err)
	}
	group, enrolment, channel := uuid.New(), uuid.New(), "catalogue-route-"+uuid.NewString()
	digest := sha256.Sum256([]byte(group.String()))
	tx, err := f.h.MigrationPool().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, statement := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO mdm_devices(device_channel_id,platform,model_family,operating_system,os_version,authentication_generation) VALUES($1,'macos','Mac','macOS','26.0',gen_random_uuid())`, []any{channel}},
		{`INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,token_update_tally,topic,push_magic,token_hex,supervised) VALUES($1,$2,$2,'device',true,1,'topic','magic','aa',true)`, []any{enrolment, channel}},
		{`INSERT INTO device_groups(id,name,current_revision,created_by_user_id,created_at,updated_at) VALUES($1,'Catalogue route group',1,$2,clock_timestamp(),clock_timestamp())`, []any{group, owner}},
		{`INSERT INTO device_group_revisions(group_id,revision,name_snapshot,membership_digest,created_by_user_id,created_at) VALUES($1,1,'Catalogue route group',$2,$3,clock_timestamp())`, []any{group, digest[:], owner}},
		{`INSERT INTO device_group_enrolment_membership_spans(group_id,added_revision,enrolment_id) VALUES($1,1,$2)`, []any{group, enrolment}},
	} {
		if _, err := tx.Exec(f.ctx, statement.sql, statement.args...); err != nil {
			t.Fatal(err)
		}
	}
	if err := tx.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}

	assignmentsPath := "/api/v1/mdm/package-catalogue/items/" + item.ID + "/assignments"
	assignBody := []byte(`{"targetKind":"group","targetId":"` + group.String() + `","versionPolicy":"follow-approved"}`)
	if response := f.do(f.auditor, http.MethodPost, assignmentsPath, "application/json", assignBody, nil); response.Code != http.StatusForbidden {
		t.Fatalf("auditor assign = %d %s, want 403", response.Code, response.Body.String())
	}
	if response := f.do(f.operator, http.MethodPost, assignmentsPath, "application/json", assignBody, func(r *http.Request) { r.Header.Set("Idempotency-Key", "catalogue-assignment-0001") }); response.Code != http.StatusBadRequest {
		t.Fatalf("assign with Idempotency-Key = %d, want 400", response.Code)
	}
	if response := f.do(f.operator, http.MethodPost, assignmentsPath, "application/json", []byte(`{"targetKind":"group","targetId":"`+group.String()+`","versionPolicy":"follow-approved","packageUrl":"https://example.test/p.pkg"}`), nil); response.Code != http.StatusBadRequest {
		t.Fatalf("assign with an unknown field = %d, want 400", response.Code)
	}
	assigned := f.do(f.operator, http.MethodPost, assignmentsPath, "application/json", assignBody, nil)
	if assigned.Code != http.StatusCreated {
		t.Fatalf("assign = %d %s", assigned.Code, assigned.Body.String())
	}
	assignment := decodeBody[pkgcatalogue.Assignment](t, assigned)
	if replay := f.do(f.operator, http.MethodPost, assignmentsPath, "application/json", assignBody, nil); replay.Code != http.StatusOK || decodeBody[pkgcatalogue.Assignment](t, replay).ID != assignment.ID {
		t.Fatalf("assign replay = %d %s, want 200 with the same assignment", replay.Code, replay.Body.String())
	}
	list := f.do(f.auditor, http.MethodGet, assignmentsPath, "", nil, nil)
	if list.Code != http.StatusOK || len(decodeBody[pkgcatalogue.Assignments](t, list).Items) != 1 {
		t.Fatalf("assignments = %d %s", list.Code, list.Body.String())
	}

	statusPath := "/api/v1/mdm/package-catalogue/items/" + item.ID + "/assignment-status"
	read := f.do(f.auditor, http.MethodGet, statusPath, "", nil, nil)
	if read.Code != http.StatusOK {
		t.Fatalf("status = %d %s", read.Code, read.Body.String())
	}
	status := decodeBody[pkgcatalogue.AssignmentStatus](t, read)
	if status.Delivery != "unavailable" || len(status.Targets) != 1 || status.Targets[0].EnrolmentID != enrolment.String() || status.Targets[0].State != pkgcatalogue.StateNoRevision {
		t.Fatalf("status = %s", read.Body.String())
	}
	for _, field := range []string{`"desired":null`, `"latestAttempt":null`, `"observation":{"state":"unknown","version":null,"observedAt":null}`} {
		if !strings.Contains(read.Body.String(), field) {
			t.Fatalf("status %s lacks %s", read.Body.String(), field)
		}
	}
	if response := f.do(f.auditor, http.MethodGet, statusPath+"?after=not-a-uuid", "", nil, nil); response.Code != http.StatusBadRequest {
		t.Fatalf("status with a malformed cursor = %d, want 400", response.Code)
	}

	reconcilePath := "/api/v1/mdm/package-catalogue/items/" + item.ID + "/reconciliation"
	if response := f.do(f.auditor, http.MethodPost, reconcilePath, "application/json", []byte(`{}`), nil); response.Code != http.StatusForbidden {
		t.Fatalf("auditor reconcile = %d, want 403", response.Code)
	}
	if response := f.do(f.operator, http.MethodPost, reconcilePath, "application/json", []byte(`{}`), nil); response.Code != http.StatusServiceUnavailable {
		t.Fatalf("reconcile without delivery = %d %s, want 503", response.Code, response.Body.String())
	}
	var queued int
	if err := f.h.MigrationPool().QueryRow(f.ctx, `SELECT count(*) FROM mdm_enterprise_application_deliveries`).Scan(&queued); err != nil || queued != 0 {
		t.Fatalf("deliveries = %d %v, want none", queued, err)
	}

	withdrawn := f.do(f.operator, http.MethodPost, assignmentsPath+"/"+assignment.ID+"/withdrawal", "application/json", []byte(`{}`), nil)
	if withdrawn.Code != http.StatusOK || decodeBody[pkgcatalogue.Assignment](t, withdrawn).WithdrawnAt == nil {
		t.Fatalf("withdraw = %d %s", withdrawn.Code, withdrawn.Body.String())
	}
	if after := decodeBody[pkgcatalogue.AssignmentStatus](t, f.do(f.auditor, http.MethodGet, statusPath, "", nil, nil)); len(after.Targets) != 0 {
		t.Fatalf("status after withdrawal = %+v, want no targets", after)
	}
}

func TestMDMPackageCatalogueRetryRouteAuthority(t *testing.T) {
	t.Parallel()
	f := newCatalogueRouteFixture(t)
	path := "/api/v1/mdm/package-catalogue/items/" + uuid.NewString() + "/delivery-retries"
	body := []byte(`{"deliveryIds":["` + uuid.NewString() + `"]}`)
	if got := f.do(f.auditor, http.MethodPost, path, "application/json", body, nil); got.Code != http.StatusForbidden {
		t.Fatalf("auditor retry: %d %s, want 403", got.Code, got.Body.String())
	}
	if got := f.do(f.operator, http.MethodPost, path, "application/json", body, func(r *http.Request) {
		r.Header.Del("X-CSRF-Token")
	}); got.Code != http.StatusUnauthorized {
		t.Fatalf("retry without CSRF header: %d %s, want 401", got.Code, got.Body.String())
	}
	if got := f.do(f.operator, http.MethodPost, path, "application/json", body, nil); got.Code != http.StatusServiceUnavailable {
		t.Fatalf("operator retry without delivery: %d %s, want 503", got.Code, got.Body.String())
	}
	if got := f.do(f.operator, http.MethodPost, path, "application/json", []byte(`{"deliveryIds":["invalid"]}`), nil); got.Code != http.StatusBadRequest {
		t.Fatalf("invalid retry: %d %s, want 400", got.Code, got.Body.String())
	}
	apps, err := appinstall.NewService(f.h.ApplicationPool(), ownerEnrollmentTestOrigin)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.service.EnableVendorDelivery(apps, nil); err != nil {
		t.Fatal(err)
	}
	const items = "/api/v1/mdm/package-catalogue/items"
	itemBody := []byte(`{"displayName":"Example Tool","installerIdentifier":"com.example.tool.pkg","publisherTeamId":"` + flatpkgtest.DefaultTeam + `","targetBundleIdentifier":"com.example.tool","targetVersionField":"CFBundleShortVersionString"}`)
	created := f.do(f.admin, http.MethodPost, items, "application/json", itemBody, nil)
	if created.Code != http.StatusCreated {
		t.Fatalf("catalogue item: %d %s", created.Code, created.Body.String())
	}
	item := decodeBody[pkgcatalogue.Item](t, created)
	got := f.do(f.operator, http.MethodPost, items+"/"+item.ID+"/delivery-retries", "application/json", body, nil)
	if got.Code != http.StatusOK || !maps.Equal(decodeBody[map[string]int](t, got), map[string]int{"reset": 0}) {
		t.Fatalf("an unrecognised delivery should be a no-op: %d %s", got.Code, got.Body.String())
	}
}

// An item at its published live-assignment bound refuses another assignment
// with the closed assignment-limit code the console names, distinct from an
// intent conflict; withdrawing one makes room again.
func TestMDMPackageCatalogueAssignmentLimitIsNamed(t *testing.T) {
	t.Parallel()
	f := newCatalogueRouteFixture(t)
	itemBody := []byte(`{"displayName":"Example Tool","installerIdentifier":"com.example.tool.pkg","publisherTeamId":"` + flatpkgtest.DefaultTeam + `","targetBundleIdentifier":"com.example.tool","targetVersionField":"CFBundleShortVersionString"}`)
	created := f.do(f.admin, http.MethodPost, "/api/v1/mdm/package-catalogue/items", "application/json", itemBody, nil)
	if created.Code != http.StatusCreated {
		t.Fatalf("create = %d %s", created.Code, created.Body.String())
	}
	item := decodeBody[pkgcatalogue.Item](t, created)
	limits, err := pkgcatalogue.LimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	var owner uuid.UUID
	if err := f.h.MigrationPool().QueryRow(f.ctx, `SELECT id FROM users ORDER BY id LIMIT 1`).Scan(&owner); err != nil {
		t.Fatal(err)
	}
	// limit+1 groups: the first limit are assigned directly, the last is the refused one.
	if _, err := f.h.MigrationPool().Exec(f.ctx, `WITH groups AS (
  INSERT INTO device_groups(id,name,current_revision,created_by_user_id,created_at,updated_at)
  SELECT gen_random_uuid(), 'Limit group '||n, 1, $1, clock_timestamp(), clock_timestamp() FROM generate_series(1,$2+1) n RETURNING id, name
), revisions AS (
  INSERT INTO device_group_revisions(group_id,revision,name_snapshot,membership_digest,created_by_user_id,created_at)
  SELECT id, 1, name, sha256(id::text::bytea), $1, clock_timestamp() FROM groups RETURNING group_id
)
INSERT INTO mdm_package_catalogue_assignments(id,item_id,target_kind,group_id,version_policy,created_by_user_id,created_at)
SELECT gen_random_uuid(), $3, 'group', group_id, 'follow-approved', $1, clock_timestamp() FROM revisions
ORDER BY group_id LIMIT $2`, owner, limits.LiveAssignmentsPerItem, item.ID); err != nil {
		t.Fatal(err)
	}
	var spare uuid.UUID
	if err := f.h.MigrationPool().QueryRow(f.ctx, `SELECT g.id FROM device_groups g WHERE NOT EXISTS (SELECT 1 FROM mdm_package_catalogue_assignments a WHERE a.group_id = g.id)`).Scan(&spare); err != nil {
		t.Fatal(err)
	}
	assignmentsPath := "/api/v1/mdm/package-catalogue/items/" + item.ID + "/assignments"
	body := []byte(`{"targetKind":"group","targetId":"` + spare.String() + `","versionPolicy":"follow-approved"}`)
	refused := f.do(f.operator, http.MethodPost, assignmentsPath, "application/json", body, nil)
	if refused.Code != http.StatusConflict || !strings.Contains(refused.Body.String(), `"error":"assignment-limit"`) {
		t.Fatalf("assign past the bound = %d %s, want 409 assignment-limit", refused.Code, refused.Body.String())
	}
	var live int
	if err := f.h.MigrationPool().QueryRow(f.ctx, `SELECT count(*) FROM mdm_package_catalogue_assignments WHERE item_id=$1 AND withdrawn_at IS NULL`, item.ID).Scan(&live); err != nil || live != limits.LiveAssignmentsPerItem {
		t.Fatalf("live assignments = %d %v, want %d", live, err, limits.LiveAssignmentsPerItem)
	}
	var first uuid.UUID
	if err := f.h.MigrationPool().QueryRow(f.ctx, `SELECT id FROM mdm_package_catalogue_assignments WHERE item_id=$1 ORDER BY id LIMIT 1`, item.ID).Scan(&first); err != nil {
		t.Fatal(err)
	}
	if response := f.do(f.operator, http.MethodPost, assignmentsPath+"/"+first.String()+"/withdrawal", "application/json", []byte(`{}`), nil); response.Code != http.StatusOK {
		t.Fatalf("withdraw = %d %s", response.Code, response.Body.String())
	}
	if response := f.do(f.operator, http.MethodPost, assignmentsPath, "application/json", body, nil); response.Code != http.StatusCreated {
		t.Fatalf("assign after a withdrawal = %d %s, want 201", response.Code, response.Body.String())
	}
}

// #1555 AC4: the three assignment writes need a fresh operations.create
// session. A session that signed in a day ago is refused with 403 on each,
// changes nothing, and can still read.
func TestMDMPackageCatalogueAssignmentWritesRunOnTheSignedInSession(t *testing.T) {
	t.Parallel()
	f := newCatalogueRouteFixture(t)
	itemBody := []byte(`{"displayName":"Example Tool","installerIdentifier":"com.example.tool.pkg","publisherTeamId":"` + flatpkgtest.DefaultTeam + `","targetBundleIdentifier":"com.example.tool","targetVersionField":"CFBundleShortVersionString"}`)
	created := f.do(f.admin, http.MethodPost, "/api/v1/mdm/package-catalogue/items", "application/json", itemBody, nil)
	if created.Code != http.StatusCreated {
		t.Fatalf("create = %d %s", created.Code, created.Body.String())
	}
	item := decodeBody[pkgcatalogue.Item](t, created)
	var owner uuid.UUID
	if err := f.h.MigrationPool().QueryRow(f.ctx, `SELECT id FROM users ORDER BY id LIMIT 1`).Scan(&owner); err != nil {
		t.Fatal(err)
	}
	rows, err := f.h.MigrationPool().Query(f.ctx, `WITH groups AS (
  INSERT INTO device_groups(id,name,current_revision,created_by_user_id,created_at,updated_at)
  SELECT gen_random_uuid(), 'Stale group '||n, 1, $1, clock_timestamp(), clock_timestamp() FROM generate_series(1,2) n RETURNING id, name
), revisions AS (
  INSERT INTO device_group_revisions(group_id,revision,name_snapshot,membership_digest,created_by_user_id,created_at)
  SELECT id, 1, name, sha256(id::text::bytea), $1, clock_timestamp() FROM groups RETURNING group_id
)
SELECT group_id FROM revisions ORDER BY group_id`, owner)
	if err != nil {
		t.Fatal(err)
	}
	groups, err := pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
	if err != nil || len(groups) != 2 {
		t.Fatalf("groups = %v %v", groups, err)
	}
	assignmentsPath := "/api/v1/mdm/package-catalogue/items/" + item.ID + "/assignments"
	assignBody := func(group uuid.UUID) []byte {
		return []byte(`{"targetKind":"group","targetId":"` + group.String() + `","versionPolicy":"follow-approved"}`)
	}
	assigned := f.do(f.operator, http.MethodPost, assignmentsPath, "application/json", assignBody(groups[0]), nil)
	if assigned.Code != http.StatusCreated {
		t.Fatalf("assign = %d %s", assigned.Code, assigned.Body.String())
	}
	assignment := decodeBody[pkgcatalogue.Assignment](t, assigned)
	reconcilePath := "/api/v1/mdm/package-catalogue/items/" + item.ID + "/reconciliation"
	if fresh := f.do(f.operator, http.MethodPost, reconcilePath, "application/json", []byte(`{}`), nil); fresh.Code != http.StatusServiceUnavailable {
		t.Fatalf("fresh reconcile = %d %s, want 503 (delivery is off, the session is accepted)", fresh.Code, fresh.Body.String())
	}

	// Package assignments are routine (#1550): a session whose proof is a
	// day old assigns, withdraws and reconciles on the signed-in session.
	if _, err := f.h.MigrationPool().Exec(f.ctx, `UPDATE sessions SET fresh_at = clock_timestamp() - interval '1 day'`); err != nil {
		t.Fatal(err)
	}
	second := f.do(f.operator, http.MethodPost, assignmentsPath, "application/json", assignBody(groups[1]), nil)
	if second.Code != http.StatusCreated {
		t.Fatalf("day-old proof assign = %d %s, want 201", second.Code, second.Body.String())
	}
	secondAssignment := decodeBody[pkgcatalogue.Assignment](t, second)
	if withdrawn := f.do(f.operator, http.MethodPost, assignmentsPath+"/"+assignment.ID+"/withdrawal", "application/json", []byte(`{}`), nil); withdrawn.Code != http.StatusOK {
		t.Fatalf("day-old proof withdraw = %d %s, want 200", withdrawn.Code, withdrawn.Body.String())
	}
	if reconciled := f.do(f.operator, http.MethodPost, reconcilePath, "application/json", []byte(`{}`), nil); reconciled.Code != http.StatusServiceUnavailable {
		t.Fatalf("day-old proof reconcile = %d %s, want 503 (delivery is off, the session is accepted)", reconciled.Code, reconciled.Body.String())
	}
	writes := func() string {
		var state string
		if err := f.h.MigrationPool().QueryRow(f.ctx, `SELECT jsonb_agg(jsonb_build_array(id, withdrawn_at IS NOT NULL) ORDER BY id)::text FROM mdm_package_catalogue_assignments`).Scan(&state); err != nil {
			t.Fatal(err)
		}
		return state
	}
	before := writes()

	// Routine is not unauthenticated: once the operator's identity ends,
	// every write is refused before delivery is consulted and
	// nothing is written.
	if _, err := f.h.MigrationPool().Exec(f.ctx, `UPDATE oidc_identities SET state = 'disabled', disabled_at = clock_timestamp() WHERE user_id = (SELECT user_id FROM access_assignments WHERE role = 'operator')`); err != nil {
		t.Fatal(err)
	}
	for _, write := range []struct {
		name, path string
		body       []byte
	}{
		{"assign", assignmentsPath, assignBody(groups[0])},
		{"withdraw", assignmentsPath + "/" + secondAssignment.ID + "/withdrawal", []byte(`{}`)},
		{"reconcile", reconcilePath, []byte(`{}`)},
	} {
		if response := f.do(f.operator, http.MethodPost, write.path, "application/json", write.body, nil); response.Code != http.StatusUnauthorized {
			t.Errorf("ended-identity %s = %d %s, want 401", write.name, response.Code, response.Body.String())
		}
	}
	if after := writes(); after != before {
		t.Fatalf("refused writes changed assignments from %s to %s", before, after)
	}
}

package mdmreadsuite

import (
	"crypto/sha256"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue/flatpkg/flatpkgtest"
)

// One delivery route owns each catalogue title (#1710). The route is selected
// over HTTP, refused while the current route holds the title, and every other
// route answers with a closed 409 code.
func TestMDMPackageCatalogueDeliveryRouteOwnsTheTitle(t *testing.T) {
	t.Parallel()
	f := newCatalogueRouteFixture(t)
	const base = "/api/v1/mdm/package-catalogue/items"
	post := func(path string, body string, status int) *httptest.ResponseRecorder {
		t.Helper()
		r := f.do(f.author(path), http.MethodPost, path, "application/json", []byte(body), nil)
		if r.Code != status {
			t.Fatalf("POST %s = %d %s, want %d", path, r.Code, r.Body.String(), status)
		}
		return r
	}
	item := decodeBody[pkgcatalogue.Item](t, post(base, `{"displayName":"Example Tool","installerIdentifier":"com.example.tool.pkg","publisherTeamId":"`+flatpkgtest.DefaultTeam+`","targetBundleIdentifier":"com.example.tool","targetVersionField":"CFBundleShortVersionString"}`, http.StatusCreated))
	if item.DeliveryRoute != pkgcatalogue.RouteCommand {
		t.Fatalf("a new item's route = %q, want command", item.DeliveryRoute)
	}
	path := base + "/" + item.ID
	routePath := path + "/delivery-route"
	raw, _, err := f.signer.Build(flatpkgtest.Default())
	if err != nil {
		t.Fatal(err)
	}
	upload := f.do(f.admin, http.MethodPost, path+"/revisions", "application/octet-stream", raw, nil)
	if upload.Code != http.StatusCreated {
		t.Fatalf("admit synthetic revision = %d %s", upload.Code, upload.Body.String())
	}
	rev := decodeBody[pkgcatalogue.Revision](t, upload)
	post(path+"/revisions/"+rev.ID+"/approval", `{"packageSha256":"`+rev.PackageSHA256+`"}`, http.StatusOK)

	pool := f.h.MigrationPool()
	digest := profileRemovalHTTPDigest("brewmdm.session-token/v1", f.operator.token)
	var actor, session string
	if err := pool.QueryRow(f.ctx, `SELECT user_id,id FROM sessions WHERE token_digest=$1`, digest[:]).Scan(&actor, &session); err != nil {
		t.Fatal(err)
	}
	group := uuid.New()
	groupDigest := sha256.Sum256(group[:])
	// The group's current revision is a deferred foreign key: both rows go in one transaction.
	groupTx, err := pool.Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = groupTx.Rollback(f.ctx) }()
	if _, err := groupTx.Exec(f.ctx, `INSERT INTO device_groups(id,name,current_revision,created_by_user_id,created_at,updated_at) VALUES($1,'Route fixture group',1,$2,clock_timestamp(),clock_timestamp())`, group, actor); err != nil {
		t.Fatal(err)
	}
	if _, err := groupTx.Exec(f.ctx, `INSERT INTO device_group_revisions(group_id,revision,name_snapshot,membership_digest,created_by_user_id,created_at) VALUES($1,1,'Route fixture group',$2,$3,clock_timestamp())`, group, groupDigest[:], actor); err != nil {
		t.Fatal(err)
	}
	if err := groupTx.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	assignBody := `{"targetKind":"group","targetId":"` + group.String() + `","versionPolicy":"fixed","revisionId":"` + rev.ID + `"}`
	assignment := decodeBody[pkgcatalogue.Assignment](t, post(path+"/assignments", assignBody, http.StatusCreated))

	if r := f.do(f.auditor, http.MethodPost, routePath, "application/json", []byte(`{"deliveryRoute":"patcher"}`), nil); r.Code != http.StatusForbidden {
		t.Fatalf("auditor route change = %d %s, want 403", r.Code, r.Body.String())
	}
	if r := f.do(f.operator, http.MethodPost, routePath, "application/json", []byte(`{"deliveryRoute":"patcher"}`), func(r *http.Request) { r.Header.Del("X-CSRF-Token") }); r.Code != http.StatusUnauthorized {
		t.Fatalf("route change without CSRF = %d, want 401", r.Code)
	}
	for _, body := range []string{`{"deliveryRoute":"store"}`, `{"deliveryRoute":"patcher","extra":true}`, `{}`} {
		post(routePath, body, http.StatusBadRequest)
	}
	if r := post(routePath, `{"deliveryRoute":"patcher"}`, http.StatusConflict); !strings.Contains(r.Body.String(), `"error":"delivery-route-held"`) {
		t.Fatalf("route change beside a live assignment = %s, want delivery-route-held", r.Body.String())
	}
	post(path+"/assignments/"+assignment.ID+"/withdrawal", `{}`, http.StatusOK)
	updated := post(routePath, `{"deliveryRoute":"patcher"}`, http.StatusOK)
	if got := decodeBody[pkgcatalogue.Item](t, updated); got.DeliveryRoute != pkgcatalogue.RoutePatcher || got.ID != item.ID || updated.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("route change returned %s", updated.Body.String())
	}
	if r := post(path+"/assignments", assignBody, http.StatusConflict); !strings.Contains(r.Body.String(), `"error":"delivery-route"`) {
		t.Fatalf("assignment under the patcher route = %s, want delivery-route", r.Body.String())
	}
	post(routePath, `{"deliveryRoute":"patcher"}`, http.StatusOK)
	expected, err := json.Marshal(map[string]any{"schemaVersion": 1, "itemId": item.ID, "sessionId": session, "deliveryRoute": "patcher", "previousDeliveryRoute": "command"})
	if err != nil {
		t.Fatal(err)
	}
	var facts, attributed int
	if err := pool.QueryRow(f.ctx, `SELECT count(*), count(*) FILTER (WHERE actor_user_id=$2 AND data=$3::jsonb) FROM audit_events WHERE event_type='mdm.package-catalogue.delivery-route-changed' AND subject_id=$1`, item.ID, actor, expected).Scan(&facts, &attributed); err != nil || facts != 1 || attributed != 1 {
		t.Fatalf("want exactly one route fact attributed to the operator session, got %d of %d (%v)", attributed, facts, err)
	}
}

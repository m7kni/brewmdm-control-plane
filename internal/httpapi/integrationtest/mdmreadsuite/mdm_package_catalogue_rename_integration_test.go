package mdmreadsuite

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue/flatpkg/flatpkgtest"
)

func TestMDMPackageCatalogueRenamePreservesCustody(t *testing.T) {
	t.Parallel()
	f := newCatalogueRouteFixture(t)
	const base = "/api/v1/mdm/package-catalogue/items"
	const newName = "Renamed Example Tool"
	post := func(path string, body []byte, status int) *httptest.ResponseRecorder {
		t.Helper()
		r := f.do(f.author(path), http.MethodPost, path, "application/json", body, nil)
		if r.Code != status {
			t.Fatalf("POST %s = %d %s, want %d", path, r.Code, r.Body.String(), status)
		}
		return r
	}
	created := post(base, []byte(`{"displayName":"Example Tool","installerIdentifier":"com.example.tool.pkg","publisherTeamId":"`+flatpkgtest.DefaultTeam+`","targetBundleIdentifier":"com.example.tool","targetVersionField":"CFBundleShortVersionString"}`), http.StatusCreated)
	item := decodeBody[pkgcatalogue.Item](t, created)
	path := base + "/" + item.ID
	name := []byte(`{"displayName":"` + newName + `"}`)
	if r := f.do(f.auditor, http.MethodPost, path+"/rename", "application/json", name, nil); r.Code != http.StatusForbidden {
		t.Fatalf("auditor rename = %d %s, want 403", r.Code, r.Body.String())
	}

	raw, _, err := f.signer.Build(flatpkgtest.Default())
	if err != nil {
		t.Fatal(err)
	}
	upload := f.do(f.admin, http.MethodPost, path+"/revisions", "application/octet-stream", raw, nil)
	if upload.Code != http.StatusCreated {
		t.Fatalf("admit synthetic revision = %d %s", upload.Code, upload.Body.String())
	}
	rev := decodeBody[pkgcatalogue.Revision](t, upload)
	revPath := path + "/revisions/" + rev.ID
	post(revPath+"/approval", []byte(`{"packageSha256":"`+rev.PackageSHA256+`"}`), http.StatusOK)
	post(path+"/promotion", []byte(`{"revisionId":"`+rev.ID+`","packageSha256":"`+rev.PackageSHA256+`"}`), http.StatusOK)

	pool := f.h.MigrationPool()
	digest := profileRemovalHTTPDigest("brewmdm.session-token/v1", f.operator.token)
	var actor, session string
	if err := pool.QueryRow(f.ctx, `SELECT user_id,id FROM sessions WHERE token_digest=$1`, digest[:]).Scan(&actor, &session); err != nil {
		t.Fatal(err)
	}
	group := uuid.New()
	groupDigest := sha256.Sum256(group[:])
	tx, err := pool.Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(f.ctx) }()
	if _, err := tx.Exec(f.ctx, `INSERT INTO device_groups(id,name,current_revision,created_by_user_id,created_at,updated_at) VALUES($1,'Rename fixture group',1,$2,clock_timestamp(),clock_timestamp())`, group, actor); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(f.ctx, `INSERT INTO device_group_revisions(group_id,revision,name_snapshot,membership_digest,created_by_user_id,created_at) VALUES($1,1,'Rename fixture group',$2,$3,clock_timestamp())`, group, groupDigest[:], actor); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	assignPath := path + "/assignments"
	assignment := decodeBody[pkgcatalogue.Assignment](t, post(assignPath, []byte(`{"targetKind":"group","targetId":"`+group.String()+`","versionPolicy":"fixed","revisionId":"`+rev.ID+`"}`), http.StatusCreated))
	get := func(path string) *httptest.ResponseRecorder {
		t.Helper()
		r := f.do(f.auditor, http.MethodGet, path, "", nil, nil)
		if r.Code != http.StatusOK {
			t.Fatalf("GET %s = %d %s", path, r.Code, r.Body.String())
		}
		return r
	}
	before := decodeBody[pkgcatalogue.ItemDetail](t, get(path))
	beforeAssignments := decodeBody[pkgcatalogue.Assignments](t, get(assignPath))
	if before.Item.ActiveRevision == nil || before.Item.ActiveRevision.ID != rev.ID || len(before.Revisions) != 1 || before.Revisions[0].Approval == nil || len(before.Promotions) != 1 || len(beforeAssignments.Items) != 1 || beforeAssignments.Items[0].ID != assignment.ID || !bytes.Equal(get(revPath+"/package").Body.Bytes(), raw) {
		t.Fatal("fixture did not establish approved, promoted, assigned package custody")
	}
	countFacts := func() int {
		t.Helper()
		var count int
		if err := pool.QueryRow(f.ctx, `SELECT count(*) FROM audit_events WHERE subject_id=$1`, item.ID).Scan(&count); err != nil {
			t.Fatal(err)
		}
		return count
	}
	beforeFacts := countFacts()
	for _, c := range []struct {
		body string
		name string
	}{
		{`{"displayName":"Renamed","installerIdentifier":"com.example.other.pkg"}`, "identity field"},
		{`{"displayName":""}`, "empty name"},
		{`{"displayName":" leading space"}`, "untrimmed name"},
		{`{"displayName":"line\nbreak"}`, "control character"},
		{`{"displayName":"` + strings.Repeat("é", 128) + `"}`, "oversized UTF-8 name"},
	} {
		if r := f.do(f.operator, http.MethodPost, path+"/rename", "application/json", []byte(c.body), nil); r.Code != http.StatusBadRequest {
			t.Fatalf("rename with %s = %d %s, want 400", c.name, r.Code, r.Body.String())
		}
	}
	if r := f.do(f.auditor, http.MethodPost, path+"/rename", "application/json", name, nil); r.Code != http.StatusForbidden {
		t.Fatalf("auditor rename with existing custody = %d, want 403", r.Code)
	}
	if r := f.do(f.operator, http.MethodPost, path+"/rename", "application/json", name, func(r *http.Request) { r.Header.Del("X-CSRF-Token") }); r.Code != http.StatusUnauthorized {
		t.Fatalf("rename without CSRF = %d, want 401", r.Code)
	}
	if got := decodeBody[pkgcatalogue.ItemDetail](t, get(path)); !reflect.DeepEqual(got, before) || countFacts() != beforeFacts {
		t.Fatal("a denied rename changed the item or its audit history")
	}

	renamePath := path + "/rename"
	before.Item.DisplayName = newName
	updated := post(renamePath, name, http.StatusOK)
	if got := decodeBody[pkgcatalogue.Item](t, updated); !reflect.DeepEqual(got, before.Item) || updated.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("rename returned %s", updated.Body.String())
	}
	if got := decodeBody[pkgcatalogue.ItemDetail](t, get(path)); !reflect.DeepEqual(got, before) {
		t.Fatalf("only displayName should change on readback, got %+v", got)
	}
	if got := decodeBody[pkgcatalogue.Assignments](t, get(assignPath)); !reflect.DeepEqual(got, beforeAssignments) || !bytes.Equal(get(revPath+"/package").Body.Bytes(), raw) {
		t.Fatal("rename changed the existing assignment or stored package bytes")
	}
	post(renamePath, name, http.StatusOK)
	var attributed int
	expected, err := json.Marshal(map[string]any{"schemaVersion": 1, "itemId": item.ID, "sessionId": session})
	if err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(f.ctx, `SELECT count(*) FROM audit_events WHERE event_type='mdm.package-catalogue.item-renamed' AND subject_id=$1 AND actor_user_id=$2 AND data=$3::jsonb`, item.ID, actor, expected).Scan(&attributed); err != nil || attributed != 1 || countFacts() != beforeFacts+1 {
		t.Fatalf("want exactly one rename fact attributed to the operator and browser session, got %d (%v)", attributed, err)
	}
}

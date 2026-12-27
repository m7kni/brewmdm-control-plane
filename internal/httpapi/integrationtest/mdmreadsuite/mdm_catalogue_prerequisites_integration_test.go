package mdmreadsuite

import (
	"fmt"
	"net/http"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue/flatpkg/flatpkgtest"
)

func TestMDMPackageCatalogueAssignmentPrerequisiteRoutes(t *testing.T) {
	t.Parallel()
	f := newCatalogueRouteFixture(t)
	const base = "/api/v1/mdm/package-catalogue/items"
	item := func(name, bundle string) string {
		t.Helper()
		body := fmt.Appendf(nil, `{"displayName":%q,"installerIdentifier":%q,"publisherTeamId":%q,"targetBundleIdentifier":%q,"targetVersionField":"CFBundleShortVersionString"}`, name, bundle+".pkg", flatpkgtest.DefaultTeam, bundle)
		response := f.do(f.admin, http.MethodPost, base, "application/json", body, nil)
		if response.Code != http.StatusCreated {
			t.Fatalf("create item = %d %s, want 201", response.Code, response.Body)
		}
		return decodeBody[pkgcatalogue.Item](t, response).ID
	}
	tool, helper := item("Example Tool", "com.example.tool"), item("Example Helper", "com.example.helper")
	group := uuid.New()
	if _, err := f.h.MigrationPool().Exec(f.ctx, `WITH actor AS (SELECT user_id AS id FROM access_assignments WHERE role='operator' LIMIT 1), inserted AS (
 INSERT INTO device_groups(id,name,current_revision,created_by_user_id,created_at,updated_at)
 SELECT $1,'Example group',1,id,clock_timestamp(),clock_timestamp() FROM actor RETURNING id,created_by_user_id
 ) INSERT INTO device_group_revisions(group_id,revision,name_snapshot,membership_digest,created_by_user_id,created_at)
 SELECT id,1,'Example group',sha256(id::text::bytea),created_by_user_id,clock_timestamp() FROM inserted`, group); err != nil {
		t.Fatal(err)
	}
	body := func(required, extra string) []byte {
		return fmt.Appendf(nil, `{"targetKind":"group","targetId":%q,"versionPolicy":"follow-approved","prerequisiteItemId":%q,"minimumOsVersion":"26.1"%s}`, group.String(), required, extra)
	}
	path := base + "/" + tool + "/assignments"
	posted := f.do(f.operator, http.MethodPost, path, "application/json", body(helper, ""), nil)
	if posted.Code != http.StatusCreated {
		t.Fatalf("assign with prerequisites = %d %s, want 201", posted.Code, posted.Body)
	}
	listed := f.do(f.auditor, http.MethodGet, path, "", nil, nil)
	if listed.Code != http.StatusOK {
		t.Fatalf("read assignments = %d %s, want 200", listed.Code, listed.Body)
	}
	assignments := decodeBody[struct{ Items []map[string]any }](t, listed).Items
	if len(assignments) != 1 || assignments[0]["prerequisiteItemId"] != helper || assignments[0]["minimumOsVersion"] != "26.1" {
		t.Fatalf("assignment lost its prerequisites: %+v", assignments)
	}
	cycle := f.do(f.operator, http.MethodPost, base+"/"+helper+"/assignments", "application/json", body(tool, ""), nil)
	if cycle.Code != http.StatusConflict || decodeBody[struct {
		Error string `json:"error"`
	}](t, cycle).Error != "prerequisite-cycle" {
		t.Fatalf("cycle = %d %s, want 409 prerequisite-cycle", cycle.Code, cycle.Body)
	}
	invalid := f.do(f.operator, http.MethodPost, path, "application/json", body(helper, `,"preInstallScript":"not allowed"`), nil)
	if invalid.Code != http.StatusBadRequest {
		t.Fatalf("unknown install instruction = %d %s, want 400", invalid.Code, invalid.Body)
	}
}

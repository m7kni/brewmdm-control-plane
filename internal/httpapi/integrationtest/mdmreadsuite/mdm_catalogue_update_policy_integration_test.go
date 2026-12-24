package mdmreadsuite

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue/flatpkg/flatpkgtest"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue/titles"
)

func TestMDMCatalogueAssignmentUpdatePolicy(t *testing.T) {
	t.Parallel()
	f := newCatalogueRouteFixture(t)
	root := "/api/v1/mdm/package-catalogue/items"
	created := f.do(f.admin, http.MethodPost, root, "application/json", fmt.Appendf(nil,
		`{"displayName":"Example Tool","installerIdentifier":"com.example.tool.pkg","publisherTeamId":%q,"targetBundleIdentifier":"com.example.tool","targetVersionField":"CFBundleShortVersionString"}`, flatpkgtest.DefaultTeam), nil)
	if created.Code != http.StatusCreated {
		t.Fatalf("create item = %d %s", created.Code, created.Body)
	}
	group := uuid.New()
	if _, err := f.h.MigrationPool().Exec(f.ctx, `WITH new_group AS (
 INSERT INTO device_groups(id,name,current_revision,created_by_user_id,created_at,updated_at)
 SELECT $1,'Timing fixture',1,id,statement_timestamp(),statement_timestamp() FROM users ORDER BY id LIMIT 1
 RETURNING id,name,current_revision,created_by_user_id,created_at
 ) INSERT INTO device_group_revisions(group_id,revision,name_snapshot,membership_digest,created_by_user_id,created_at)
 SELECT id,current_revision,name,sha256(uuid_send(id)),created_by_user_id,created_at FROM new_group`, group); err != nil {
		t.Fatal(err)
	}
	path := root + "/" + decodeBody[pkgcatalogue.Item](t, created).ID + "/assignments"
	request := func(deadline string) *httptest.ResponseRecorder {
		body := fmt.Appendf(nil, `{"targetKind":"group","targetId":%q,"versionPolicy":"follow-approved","mode":"update-only","releaseDelayDays":2,"deadlineDays":%s}`, group.String(), deadline)
		return f.do(f.operator, http.MethodPost, path, "application/json", body, nil)
	}
	for _, tc := range []struct {
		deadline string
		want     int
	}{{"3", 201}, {"3", 200}, {"4", 409}, {"-1", 400}, {"null", 400}, {"3.5", 400}} {
		if got := request(tc.deadline); got.Code != tc.want {
			t.Fatalf("assignment deadline %s = %d, want %d", tc.deadline, got.Code, tc.want)
		}
	}
	read := f.do(f.auditor, http.MethodGet, path, "", nil, nil)
	if read.Code != http.StatusOK {
		t.Fatalf("read = %d %s", read.Code, read.Body)
	}
	list := decodeBody[struct {
		Items []struct {
			Mode             string `json:"mode"`
			ReleaseDelayDays int    `json:"releaseDelayDays"`
			DeadlineDays     int    `json:"deadlineDays"`
		}
	}](t, read)
	if len(list.Items) != 1 || list.Items[0].Mode != "update-only" || list.Items[0].ReleaseDelayDays != 2 || list.Items[0].DeadlineDays != 3 {
		t.Fatalf("assignment readback = %s", read.Body)
	}
	definitions, err := titles.Shipped()
	if err != nil {
		t.Fatal(err)
	}
	for _, title := range definitions {
		if title.ReleaseSource == nil || title.ReleaseSource.UpdateOwner != "vendor" {
			continue
		}
		vendor := f.do(f.admin, http.MethodPost, root, "application/json", fmt.Appendf(nil,
			`{"displayName":"Vendor-owned fixture","installerIdentifier":"com.example.vendor.pkg","publisherTeamId":%q,"targetBundleIdentifier":%q,"targetVersionField":%q}`,
			flatpkgtest.DefaultTeam, title.TargetBundleIdentifier, title.TargetVersionField), nil)
		if vendor.Code != http.StatusCreated {
			t.Fatalf("create vendor-owned title = %d %s", vendor.Code, vendor.Body)
		}
		path = root + "/" + decodeBody[pkgcatalogue.Item](t, vendor).ID + "/assignments"
		if refused := request("3"); refused.Code != http.StatusConflict || !strings.Contains(refused.Body.String(), `"error":"unsupported-update-owner"`) {
			t.Fatalf("vendor-owned assignment = %d %s, want unsupported-update-owner", refused.Code, refused.Body)
		}
		return
	}
	t.Fatal("the shipped definitions lacked a vendor-owned title fixture")
}

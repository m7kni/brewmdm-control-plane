package mdmreadsuite

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/appinstall"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue/flatpkg/flatpkgtest"
)

const nonfeedCataloguePath = "/api/v1/mdm/package-catalogue"

func TestMDMCatalogueNonFeedOperatorRead(t *testing.T) {
	t.Parallel()
	f := newCatalogueRouteFixture(t)
	read := f.do(f.operator, http.MethodGet, nonfeedCataloguePath, "", nil, nil)
	if read.Code != http.StatusOK || read.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("catalogue read = %d %s", read.Code, read.Body)
	}
	catalogue := decodeBody[struct {
		CuratedTitles []struct {
			ID                string          `json:"id"`
			Platform          string          `json:"platform"`
			EligibilitySource string          `json:"eligibilitySource"`
			ReleaseSource     json.RawMessage `json:"releaseSource"`
			Archive           json.RawMessage `json:"archive"`
			NonFeed           json.RawMessage `json:"nonFeed"`
		} `json:"curatedTitles"`
	}](t, read)
	wantIntake := map[string]string{"amazon-workspaces": "public-archive", "zoom": "customer-upload"}
	feeds := 0
	for _, title := range catalogue.CuratedTitles {
		if title.Platform != "macOS" || title.EligibilitySource != "verified-installer" {
			t.Errorf("operator catalogue omits reviewed platform or eligibility source: %s", title.ID)
		}
		if title.Archive != nil {
			t.Errorf("%s exposed internal archive details", title.ID)
		}
		intake, manual := wantIntake[title.ID]
		if !manual {
			if title.NonFeed != nil || len(title.ReleaseSource) == 0 || string(title.ReleaseSource) == "null" {
				t.Errorf("%s is missing its feed or has non-feed facts", title.ID)
			}
			feeds++
			continue
		}
		delete(wantIntake, title.ID)
		if string(title.ReleaseSource) != "null" {
			t.Errorf("%s advertised an automated release source: %s", title.ID, title.ReleaseSource)
		}
		var facts struct {
			Intake                string   `json:"intake"`
			Channel               string   `json:"channel"`
			Architectures         []string `json:"architectures"`
			UpdateOwner           string   `json:"updateOwner"`
			UpdateBehaviour       string   `json:"updateBehaviour"`
			EnterpriseAlternative string   `json:"enterpriseAlternative"`
		}
		if title.NonFeed == nil {
			t.Errorf("operator catalogue omits non-feed facts: %s", title.ID)
			continue
		}
		decoder := json.NewDecoder(strings.NewReader(string(title.NonFeed)))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&facts); err != nil {
			t.Fatalf("decode %s non-feed facts: %v", title.ID, err)
		}
		if facts.Intake != intake || facts.Channel != "stable" || !slices.Equal(facts.Architectures, []string{"arm64", "x86_64"}) ||
			facts.UpdateOwner != "vendor" || facts.UpdateBehaviour == "" || facts.EnterpriseAlternative == "" {
			t.Errorf("%s non-feed facts = %+v", title.ID, facts)
		}
	}
	if feeds != 14 || len(wantIntake) != 0 {
		t.Errorf("catalogue has %d feed titles and is missing %v", feeds, wantIntake)
	}
}

func TestMDMCatalogueNonFeedAssignmentWrites(t *testing.T) {
	t.Parallel()
	f := newCatalogueRouteFixture(t)
	target := nonfeedCatalogueEnrolment(t, f)
	for _, tc := range []struct{ id, bundle string }{
		{"public-archive", "com.amazon.workspaces.updater"},
		{"customer-upload", "us.zoom.xos"},
		{"unrelated", "com.example.tool"},
	} {
		t.Run(tc.id, func(t *testing.T) {
			item := nonfeedCatalogueItem(t, f, tc.bundle)
			path := nonfeedCataloguePath + "/items/" + item + "/assignments"
			request := func(c catalogueCaller, policy string) *httptest.ResponseRecorder {
				body := fmt.Appendf(nil, `{"targetKind":"enrolment","targetId":%q,"versionPolicy":"follow-approved"%s}`, target, policy)
				return f.do(c, http.MethodPost, path, "application/json", body, nil)
			}
			const timed = `,"mode":"update-only","releaseDelayDays":2,"deadlineDays":3`
			if denied := request(f.auditor, timed); denied.Code != http.StatusForbidden {
				t.Fatalf("auditor policy write = %d %s; want 403", denied.Code, denied.Body)
			}
			if tc.id == "unrelated" {
				if created := request(f.operator, timed); created.Code != http.StatusCreated || decodeBody[pkgcatalogue.Assignment](t, created).DeadlineDays != 3 {
					t.Fatalf("unrelated title did not accept native timing: %d %s", created.Code, created.Body)
				}
				return
			}
			for _, policy := range []string{`,"mode":"update-only"`, `,"releaseDelayDays":2`, `,"deadlineDays":3`} {
				denied := request(f.operator, policy)
				if denied.Code != http.StatusConflict {
					t.Fatalf("new conflicting native policy was not refused with 409: got %d", denied.Code)
				}
				if !strings.Contains(denied.Body.String(), `"error":"unsupported-update-owner"`) || !strings.Contains(denied.Body.String(), `"reason":"vendor-self-update"`) {
					t.Fatalf("policy refusal needs the vendor-self-update reason: %s", denied.Body)
				}
			}
			if created := request(f.operator, ""); created.Code != http.StatusCreated || decodeBody[pkgcatalogue.Assignment](t, created).Mode != "required" {
				t.Fatalf("default required assignment = %d %s; want 201 required", created.Code, created.Body)
			}
		})
	}
}

func TestMDMCatalogueNonFeedExistingPolicyIsPreserved(t *testing.T) {
	t.Parallel()
	f := newCatalogueRouteFixture(t)
	apps, err := appinstall.NewService(f.h.ApplicationPool(), ownerEnrollmentTestOrigin)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.service.EnableVendorDelivery(apps, nil); err != nil {
		t.Fatal(err)
	}
	const bundle = "us.zoom.xos"
	item := nonfeedCatalogueItem(t, f, bundle)
	path := nonfeedCataloguePath + "/items/" + item
	pkg := flatpkgtest.Default()
	pkg.Identifier += "." + bundle
	pkg.BundleID = bundle
	raw, _, err := f.signer.Build(pkg)
	if err != nil {
		t.Fatal(err)
	}
	staged := f.do(f.admin, http.MethodPost, path+"/revisions", "application/octet-stream", raw, nil)
	if staged.Code != http.StatusCreated {
		t.Fatalf("stage fixture revision = %d %s", staged.Code, staged.Body)
	}
	rev := decodeBody[pkgcatalogue.Revision](t, staged)
	if approved := f.do(f.admin, http.MethodPost, path+"/revisions/"+rev.ID+"/approval", "application/json", fmt.Appendf(nil, `{"packageSha256":%q}`, rev.PackageSHA256), nil); approved.Code != http.StatusOK {
		t.Fatalf("approve fixture revision = %d %s", approved.Code, approved.Body)
	}
	target, legacy := nonfeedCatalogueEnrolment(t, f), uuid.NewString()
	if _, err := f.h.MigrationPool().Exec(f.ctx, `INSERT INTO mdm_package_catalogue_assignments
 (id,item_id,target_kind,enrolment_id,version_policy,revision_id,created_by_user_id,created_at,mode,release_delay_days,deadline_days)
 SELECT $1,id,'enrolment',$2,'fixed',$3,created_by_user_id,clock_timestamp(),'update-only',2,3 FROM mdm_package_catalogue_items WHERE id=$4`, legacy, target, rev.ID, item); err != nil {
		t.Fatal(err)
	}
	readAssignment := func() pkgcatalogue.Assignment {
		t.Helper()
		read := f.do(f.operator, http.MethodGet, path+"/assignments", "", nil, nil)
		if read.Code != http.StatusOK {
			t.Fatalf("existing policy read = %d %s", read.Code, read.Body)
		}
		list := decodeBody[pkgcatalogue.Assignments](t, read)
		if len(list.Items) != 1 || list.Items[0].ID != legacy || list.Items[0].WithdrawnAt != nil || list.Items[0].Mode != "update-only" ||
			list.Items[0].ReleaseDelayDays != 2 || list.Items[0].DeadlineDays != 3 {
			t.Fatalf("existing assignment was not preserved: %s", read.Body)
		}
		return list.Items[0]
	}
	before := readAssignment()
	if renamed := f.do(f.operator, http.MethodPost, path+"/rename", "application/json", []byte(`{"displayName":"Renamed fixture"}`), nil); renamed.Code != http.StatusOK {
		t.Fatalf("unrelated rename = %d %s", renamed.Code, renamed.Body)
	}
	replay := fmt.Appendf(nil, `{"targetKind":"enrolment","targetId":%q,"versionPolicy":"fixed","revisionId":%q,"mode":"update-only","releaseDelayDays":2,"deadlineDays":3}`, target, rev.ID)
	if response := f.do(f.operator, http.MethodPost, path+"/assignments", "application/json", replay, nil); response.Code != http.StatusOK || decodeBody[pkgcatalogue.Assignment](t, response).ID != legacy {
		t.Fatalf("identical legacy policy replay = %d %s; want 200 with the saved assignment", response.Code, response.Body)
	}
	for _, request := range []struct{ method, suffix, contentType string }{
		{http.MethodGet, "/assignment-status", ""}, {http.MethodPost, "/reconciliation", "application/json"},
	} {
		var body []byte
		if request.method == http.MethodPost {
			body = []byte(`{}`)
		}
		response := f.do(f.operator, request.method, path+request.suffix, request.contentType, body, nil)
		if response.Code != http.StatusOK {
			t.Fatalf("legacy %s = %d %s", request.suffix, response.Code, response.Body)
		}
		status := decodeBody[pkgcatalogue.AssignmentStatus](t, response)
		if len(status.Targets) != 1 || status.Targets[0].Desired == nil || status.Targets[0].Desired.RevisionID != rev.ID ||
			status.Targets[0].State != pkgcatalogue.StateAwaitingInventory || status.Targets[0].IneligibleReason != nil {
			t.Fatalf("legacy %s no longer evaluates the saved policy: %s", request.suffix, response.Body)
		}
	}
	if after := readAssignment(); !reflect.DeepEqual(after, before) {
		t.Fatalf("legacy policy changed: before %+v, after %+v", before, after)
	}
}

func nonfeedCatalogueItem(t *testing.T, f catalogueRouteFixture, bundle string) string {
	t.Helper()
	// An operator may choose a different installer, signer or name for an item;
	// native update ownership still applies to the installed app's bundle.
	body := fmt.Appendf(nil, `{"displayName":"Policy fixture","installerIdentifier":%q,"publisherTeamId":%q,"targetBundleIdentifier":%q,"targetVersionField":"CFBundleShortVersionString"}`, flatpkgtest.Default().Identifier+"."+bundle, flatpkgtest.DefaultTeam, bundle)
	created := f.do(f.admin, http.MethodPost, nonfeedCataloguePath+"/items", "application/json", body, nil)
	if created.Code != http.StatusCreated {
		t.Fatalf("create fixture item = %d %s", created.Code, created.Body)
	}
	return decodeBody[pkgcatalogue.Item](t, created).ID
}

func nonfeedCatalogueEnrolment(t *testing.T, f catalogueRouteFixture) string {
	t.Helper()
	id, channel := uuid.NewString(), "policy-fixture-"+uuid.NewString()
	if _, err := f.h.MigrationPool().Exec(f.ctx, `WITH device AS (
 INSERT INTO mdm_devices(device_channel_id,platform,model_family,operating_system,os_version,authentication_generation)
 VALUES($2,'macos','Mac','macOS','26.0',gen_random_uuid()) RETURNING device_channel_id
), enrolment AS (
 INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,token_update_tally,topic,push_magic,token_hex,supervised)
 SELECT $1,device_channel_id,device_channel_id,'device',true,1,'topic','magic','aa',true FROM device RETURNING id
)
INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) SELECT id,8191 FROM enrolment`, id, channel); err != nil {
		t.Fatal(err)
	}
	return id
}

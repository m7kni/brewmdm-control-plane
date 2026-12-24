package mdmreadsuite

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue/flatpkg/flatpkgtest"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/thirdpartypatcher"
)

func TestAppAutoPatchPreviewReadsMountedCatalogueBindings(t *testing.T) {
	t.Parallel()
	f := newCatalogueRouteFixture(t)
	pool := f.h.ApplicationPool()
	service, err := thirdpartypatcher.NewService(pool, nil)
	if err != nil {
		t.Fatal(err)
	}
	limits, err := thirdpartypatcher.LoadLimits()
	if err != nil {
		t.Fatal(err)
	}
	router, ok := f.router.(chi.Router)
	if !ok {
		t.Fatal("catalogue router cannot mount the preview")
	}
	if err := httpapi.MountThirdPartyPatcherRoutes(router, httpapi.ThirdPartyPatcherRoutesConfig{Sessions: auth.NewStore(pool), Service: service, Limits: limits, ExpectedOrigin: ownerEnrollmentTestOrigin}); err != nil {
		t.Fatal(err)
	}
	const items = "/api/v1/mdm/package-catalogue/items"
	const preview = "/api/v1/settings/third-party-patcher/app-auto-patch/preview"
	post := func(caller catalogueCaller, path, body string, want int) *httptest.ResponseRecorder {
		t.Helper()
		w := f.do(caller, http.MethodPost, path, "application/json", []byte(body), nil)
		if w.Code != want {
			t.Fatalf("%s: HTTP %d, want %d: %s", path, w.Code, want, w.Body.String())
		}
		return w
	}
	create := func(suffix string) string {
		t.Helper()
		w := post(f.admin, items, `{"displayName":"Fixture `+suffix+`","installerIdentifier":"com.example.fixture.`+suffix+`.pkg","publisherTeamId":"`+flatpkgtest.DefaultTeam+`","targetBundleIdentifier":"com.example.fixture.`+suffix+`","targetVersionField":"CFBundleShortVersionString"}`, http.StatusCreated)
		return decodeBody[pkgcatalogue.Item](t, w).ID
	}
	bind := func(id, value string) {
		t.Helper()
		post(f.operator, items+"/"+id+"/patcher-label", `{"patcherLabel":`+value+`}`, http.StatusOK)
	}
	first, second := create("First"), create("Second")
	for _, id := range []string{first, second} {
		post(f.operator, items+"/"+id+"/delivery-route", `{"deliveryRoute":"patcher"}`, http.StatusOK)
	}
	bind(first, `"fixture-first"`)
	bind(second, `"fixture-second"`)
	read := func(selection string, want int) *httptest.ResponseRecorder {
		t.Helper()
		w := post(f.auditor, preview, `{"release":"4.1.0-160","ignoreExternalDrives":true,"titles":[`+selection+`]}`, want)
		if w.Header().Get("Cache-Control") != "no-store" {
			t.Fatal("preview was cacheable")
		}
		return w
	}
	one := `{"itemId":"` + first + `","patcherLabel":"fixture-first"}`
	two := `{"itemId":"` + second + `","patcherLabel":"fixture-second"}`
	selection := two + "," + one
	bare := decodeBody[thirdpartypatcher.AppAutoPatchPreview](t, read("", http.StatusOK))
	checked := decodeBody[thirdpartypatcher.AppAutoPatchPreview](t, read(selection, http.StatusOK))
	if checked.Scope != nil || checked.Preferences != bare.Preferences || checked.Preferences.SHA256 == "" || len(checked.Titles) != 2 {
		t.Fatalf("unexpected preview %+v", checked)
	}
	for i, want := range []thirdpartypatcher.AppAutoPatchTitle{
		{ItemID: second, DisplayName: "Fixture Second", TargetBundleIdentifier: "com.example.fixture.second", PublisherTeamID: flatpkgtest.DefaultTeam, PatcherLabel: "fixture-second", Install: "update"},
		{ItemID: first, DisplayName: "Fixture First", TargetBundleIdentifier: "com.example.fixture.first", PublisherTeamID: flatpkgtest.DefaultTeam, PatcherLabel: "fixture-first", Install: "update"},
	} {
		if checked.Titles[i] != want {
			t.Fatalf("title %d = %+v, want %+v", i, checked.Titles[i], want)
		}
	}
	reordered := decodeBody[thirdpartypatcher.AppAutoPatchPreview](t, read(one+","+two, http.StatusOK))
	if checked.ContentSHA256 == "" || checked.ContentSHA256 == bare.ContentSHA256 ||
		reordered.ContentSHA256 != checked.ContentSHA256 || len(reordered.Titles) != 2 ||
		reordered.Titles[0] != checked.Titles[1] || reordered.Titles[1] != checked.Titles[0] {
		t.Fatal("the content digest must identify the selected titles while the response preserves request order")
	}
	onlyFirst := decodeBody[thirdpartypatcher.AppAutoPatchPreview](t, read(one, http.StatusOK))
	onlySecond := decodeBody[thirdpartypatcher.AppAutoPatchPreview](t, read(two, http.StatusOK))
	if onlyFirst.Preferences != checked.Preferences || onlySecond.Preferences != checked.Preferences ||
		onlyFirst.ContentSHA256 == onlySecond.ContentSHA256 || onlyFirst.ContentSHA256 == checked.ContentSHA256 || onlySecond.ContentSHA256 == checked.ContentSHA256 {
		t.Fatal("different sets of checked titles must change only the content digest when preferences are unchanged")
	}
	refuse := func(selection string) {
		t.Helper()
		failure := decodeBody[struct {
			Error         string    `json:"error"`
			Titles        []any     `json:"titles"`
			Preferences   *struct{} `json:"preferences"`
			ContentSHA256 *string   `json:"contentSha256"`
		}](t, read(selection, http.StatusUnprocessableEntity))
		if failure.Error != "invalid-settings" || failure.Titles != nil || failure.Preferences != nil || failure.ContentSHA256 != nil {
			t.Fatalf("preview did not refuse the whole selection: %+v", failure)
		}
	}
	refuse(one + "," + one)
	bind(first, `"fixture-replaced"`)
	refuse(selection)
	rebound := decodeBody[thirdpartypatcher.AppAutoPatchPreview](t, read(`{"itemId":"`+first+`","patcherLabel":"fixture-replaced"}`, http.StatusOK))
	if rebound.ContentSHA256 == onlyFirst.ContentSHA256 || rebound.Preferences != onlyFirst.Preferences {
		t.Fatal("a replacement label must change the reviewed content while leaving preferences alone")
	}
	bind(first, "null")
	refuse(selection)
	// A different live route with a case variant of the same bundle is ambiguous.
	create("second")
	refuse(two)
	var writes int
	if err := f.h.MigrationPool().QueryRow(f.ctx, `SELECT
 (SELECT count(*) FROM third_party_patcher_profile_revisions)+
 (SELECT count(*) FROM third_party_patcher_profile_publications)+
 (SELECT count(*) FROM third_party_patcher_rollout_assignments)+
 (SELECT count(*) FROM third_party_patcher_enrolment_title_claims)+
 (SELECT count(*) FROM mdm_enrolment_queue)`).Scan(&writes); err != nil || writes != 0 {
		t.Fatalf("preview wrote %d profile, rollout, claim or command rows: %v", writes, err)
	}
}

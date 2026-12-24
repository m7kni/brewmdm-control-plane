package pkgcatalogue_test

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/appinstall"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue/flatpkg/flatpkgtest"
)

func TestCatalogueInstallOnOneMac(t *testing.T) {
	t.Parallel()
	f, _ := newHostedFixture(t)
	const origin = "https://console.example.test"
	pool := f.h.ApplicationPool()
	appsService, err := appinstall.NewService(pool, origin)
	if err != nil {
		t.Fatal(err)
	}
	router := chi.NewRouter()
	if err := httpapi.MountMDMPackageCatalogueRoutes(router, httpapi.MDMPackageCatalogueRoutesConfig{Sessions: auth.NewStore(pool), Service: f.service, ExpectedOrigin: origin}); err != nil {
		t.Fatal(err)
	}
	one, two, noRights := f.mac(t, 8191), f.mac(t, 8191), f.mac(t, 8191)
	if _, err := f.h.MigrationPool().Exec(f.ctx, `UPDATE mdm_issued_access_rights SET rights_mask=1 WHERE enrolment_id=$1`, noRights); err != nil {
		t.Fatal(err)
	}
	credentials := func(session auth.Session) (string, string) {
		t.Helper()
		cred, err := auth.NewSessionCredentials(auth.GeneralSession, rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		token := sha256.Sum256(append([]byte("brewmdm.session-token/v1\x00"), cred.SessionToken...))
		csrf := sha256.Sum256(append([]byte("brewmdm.session-csrf/v1\x00"), cred.CSRFToken...))
		if _, err := f.h.MigrationPool().Exec(f.ctx, `UPDATE sessions SET token_digest=$2, csrf_digest=$3 WHERE id=$1`, session.ID, token[:], csrf[:]); err != nil {
			t.Fatal(err)
		}
		encode := base64.RawURLEncoding.EncodeToString
		return encode(cred.SessionToken), encode(cred.CSRFToken)
	}
	ownerToken, ownerCSRF := credentials(f.owner)
	auditorToken, auditorCSRF := credentials(f.auditor)
	post := func(target uuid.UUID, selection, key string, auditor bool) *httptest.ResponseRecorder {
		t.Helper()
		token, csrf := ownerToken, ownerCSRF
		if auditor {
			token, csrf = auditorToken, auditorCSRF
		}
		req := httptest.NewRequest(http.MethodPost, origin+"/api/v1/mdm/package-catalogue/items/"+f.item.String()+"/install", strings.NewReader(`{"enrolmentId":"`+target.String()+`"`+selection+`}`)).WithContext(f.ctx)
		req.Header.Set("Cookie", "__Host-brewmdm-session="+token+"; __Host-brewmdm-csrf="+csrf)
		req.Header.Set("X-CSRF-Token", csrf)
		req.Header.Set("Origin", origin)
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.Header.Set("Sec-Fetch-Mode", "cors")
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Idempotency-Key", key)
		recorder := httptest.NewRecorder()
		router.ServeHTTP(recorder, req)
		return recorder
	}
	assertStatus := func(response *httptest.ResponseRecorder, want int) {
		t.Helper()
		if response.Code != want {
			t.Fatalf("catalogue install status = %d, want %d: %s", response.Code, want, response.Body)
		}
	}
	const key = "catalogue-one-mac-0001"
	f.promote(t, f.first)
	queued := post(one, "", key, false)
	assertStatus(queued, http.StatusAccepted)
	var receipt appinstall.Delivery
	if err := json.Unmarshal(queued.Body.Bytes(), &receipt); err != nil || receipt.ExpectedVersion != f.first.TargetVersion {
		t.Fatalf("unexpected delivery receipt: %+v, %v", receipt, err)
	}
	second := f.admitApproved(t, func(p *flatpkgtest.Package) { p.Payload = []byte("different synthetic package bytes") })
	f.promote(t, second)
	replay := post(one, "", key, false)
	assertStatus(replay, http.StatusAccepted)
	if !bytes.Equal(queued.Body.Bytes(), replay.Body.Bytes()) {
		t.Fatal("retry after promotion did not return the original receipt")
	}
	assertStatus(post(two, "", key, false), http.StatusConflict)
	assertStatus(post(two, `,"packageUrl":"https://ignored.example.test/installer.pkg"`, key, false), http.StatusBadRequest)
	assertStatus(post(two, "", key, true), http.StatusForbidden)
	assertStatus(post(noRights, "", "catalogue-one-mac-0002", false), http.StatusForbidden)
	if n := f.deliveries(t, two); n != 0 {
		t.Fatalf("unselected Mac has %d deliveries", n)
	}
	if n := f.count(t, `SELECT count(*) FROM mdm_package_catalogue_assignments WHERE item_id=$1`, f.item); n != 0 {
		t.Fatalf("a one-off install made %d standing assignments", n)
	}
	read := func() appinstall.DeliveryStatus {
		t.Helper()
		list, err := appsService.ReadDeliveries(f.ctx, f.owner, one)
		if err != nil || len(list.Items) != 1 || list.Items[0].ID != receipt.ID {
			t.Fatalf("delivery list = %+v, %v; want the one selected delivery", list, err)
		}
		return list.Items[0]
	}
	if status := read(); status.Queued.Command != "queued" || status.PackageSHA256 != f.first.PackageSHA256 || status.PackageSize != f.first.PackageSize {
		t.Fatalf("queued delivery uses the wrong metadata: %+v", status)
	}
	installUUID, manifestURL := f.sent(t, one)
	f.fetched(t, manifestURL, f.first)
	f.answer(t, one, installUUID, nil)
	if status := read(); status.Acknowledgement.State != "acknowledged" || status.Verification.State == "installed" {
		t.Fatalf("acknowledgement was not separate from verification: %+v", status)
	}
	verifyUUID, _ := f.next(t, one)
	f.answer(t, one, verifyUUID, apps(tool(f.first.TargetVersion)))
	if status := read(); status.Verification.State != "installed" {
		t.Fatalf("fresh inventory did not verify the one-off delivery: %+v", status)
	}

	unapproved, _, err := f.service.AdmitRevision(f.ctx, f.owner, f.item, bytes.NewReader(f.build(t, "trusted", func(p *flatpkgtest.Package) { p.Payload = []byte("unapproved synthetic package") })), -1, nil)
	if err != nil {
		t.Fatal(err)
	}
	// The package names its own macOS minimum. An older Mac, or one whose version
	// is not known, is refused with a code that says so.
	below := f.mac(t, 8191)
	f.setPackageMinimum(t, second.PackageSHA256, "26.1")
	refused := func(code string) {
		t.Helper()
		response := post(below, "", "catalogue-one-mac-0004", false)
		assertStatus(response, http.StatusConflict)
		var body struct {
			Error string `json:"error"`
		}
		if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil || body.Error != code {
			t.Fatalf("refusal = %s, want %s", response.Body, code)
		}
		if n := f.deliveries(t, below); n != 0 {
			t.Fatalf("the refused Mac has %d deliveries", n)
		}
	}
	refused("os-below-minimum")
	f.setOptionalMacVersion(t, below, "26.2")
	refused("os-inventory-unavailable")
	f.updatesTo(t, below, "26.2")
	assertStatus(post(below, "", "catalogue-one-mac-0004", false), http.StatusAccepted)

	const fixedKey = "catalogue-one-mac-0003"
	assertStatus(post(two, `,"revisionId":"`+unapproved.ID+`"`, fixedKey, false), http.StatusConflict)
	assertStatus(post(two, `,"revisionId":"`+f.first.ID+`"`, fixedKey, false), http.StatusAccepted)
	_, fixedManifest := f.sent(t, two)
	packageURL, _ := f.fetched(t, fixedManifest, f.first)
	if _, err := f.h.MigrationPool().Exec(f.ctx, `UPDATE mdm_devices SET authentication_generation=gen_random_uuid() WHERE device_channel_id=(SELECT device_channel_id FROM mdm_enrolments WHERE id=$1)`, two); err != nil {
		t.Fatal(err)
	}
	f.refuses(t, "previous authentication generation", fixedManifest, packageURL)
}

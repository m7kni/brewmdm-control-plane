package fleetbrewfilesuite

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/brewfile"
	"github.com/m7kni/brewmdm-control-plane/internal/codeownership"
	"github.com/m7kni/brewmdm-control-plane/internal/fleetconfig"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

// Request validation and session authority must fail before an
// unmanaged resource lookup; no successful receipt or ownership is seeded.
func TestCodeOwnershipSuspensionHTTPRejectsInvalidAuthorityAndReasons(t *testing.T) {
	t.Parallel()
	f := newFleetApplyFixture(t)
	group := f.consoleGroup("Unmanaged")
	f.router = f.composeWith(false, func(config *httpapi.RouterConfig) {
		config.CodeOwnership = &httpapi.CodeOwnershipRoutesConfig{Sessions: ownerWaveTwoSessionsStub{session: f.owner}, Service: codeownership.NewService(f.h.ApplicationPool()), ExpectedOrigin: "https://console.example.test"}
	})
	path := "/api/v1/fleet-config/ownership/group/" + group + "/suspend"
	limits, err := adminapi.FleetConfigLimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, raw string
		status    int
	}{
		{"missing", `{}`, 400},
		{"unknown", `{"reason":"repair","extra":true}`, 400},
		{"duplicate", `{"reason":"repair","reason":"second"}`, 400},
		{"blank", `{"reason":"  "}`, 400},
		{"control", `{"reason":"repair\nnow"}`, 400},
		{"trailing", `{"reason":"repair"}{}`, 400},
	} {
		t.Run(tc.name, func(t *testing.T) {
			response := ownershipBrowserPost(f, path, tc.raw, "")
			if response.Code != tc.status {
				t.Fatalf("request=%d %s", response.Code, response.Body.String())
			}
		})
	}
	// The bound is UTF-8 bytes, not rune or UTF-16 code-unit count.
	exact := strings.Repeat("é", int(limits.GeneralStringUTF8Bytes/2)) // #nosec G115 -- the committed authority parser rejects every bound at or above native MaxInt.
	for _, tc := range []struct {
		reason string
		status int
	}{{exact, 404}, {exact + "x", 400}} {
		raw, _ := json.Marshal(map[string]string{"reason": tc.reason})
		response := ownershipBrowserPost(f, path, string(raw), "")
		if response.Code != tc.status || response.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("reason bytes=%d status=%d %s", len(tc.reason), response.Code, response.Body.String())
		}
	}
	if response := ownershipBrowserPost(f, path, `{"reason":"repair"}`, "forbidden-idempotency"); response.Code != 400 {
		t.Fatalf("idempotency accepted=%d", response.Code)
	}
	for _, tc := range []struct {
		name   string
		status int
		mutate func(*http.Request)
	}{
		{"csrf", 401, func(r *http.Request) {
			r.Header.Set("X-CSRF-Token", base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{3}, 32)))
		}},
		{"bearer", 400, func(r *http.Request) { r.Header.Set("Authorization", "Bearer invalid") }},
		{"origin", 400, func(r *http.Request) { r.Header.Set("Origin", "https://other.example.test") }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			response := ownershipBrowserPost(f, path, `{"reason":"repair"}`, "", tc.mutate)
			if response.Code != tc.status {
				t.Fatalf("request=%d %s", response.Code, response.Body.String())
			}
		})
	}
	if _, err = f.h.ApplicationPool().Exec(f.ctx, `UPDATE access_assignments SET role='operator' WHERE user_id=$1`, f.owner.UserID); err != nil {
		t.Fatal(err)
	}
	if response := ownershipBrowserPost(f, path, `{"reason":"repair"}`, ""); response.Code != 403 {
		t.Fatalf("Operator=%d %s", response.Code, response.Body.String())
	}
	if _, err = f.h.ApplicationPool().Exec(f.ctx, `UPDATE access_assignments SET role='owner' WHERE user_id=$1`, f.owner.UserID); err != nil {
		t.Fatal(err)
	}
	// Suspension is routine (#1550): the refused Owner's provider
	// identity has ended; a day-old proof alone is admitted.
	if _, err = f.h.ApplicationPool().Exec(f.ctx, `UPDATE sessions SET fresh_at=clock_timestamp()-interval '1 day' WHERE id=$1`, f.owner.ID); err != nil {
		t.Fatal(err)
	}
	if _, err = f.h.ApplicationPool().Exec(f.ctx, `UPDATE oidc_identities SET state='disabled',disabled_at=clock_timestamp() WHERE user_id=$1`, f.owner.UserID); err != nil {
		t.Fatal(err)
	}
	if response := ownershipBrowserPost(f, path, `{"reason":"repair"}`, ""); response.Code != 403 {
		t.Fatalf("ended-identity Owner=%d %s", response.Code, response.Body.String())
	}
	if _, err = f.h.ApplicationPool().Exec(f.ctx, `UPDATE oidc_identities SET state='active',disabled_at=NULL WHERE user_id=$1`, f.owner.UserID); err != nil {
		t.Fatal(err)
	}
	if _, err = f.h.ApplicationPool().Exec(f.ctx, `UPDATE sessions SET fresh_at=clock_timestamp() WHERE id=$1`, f.owner.ID); err != nil {
		t.Fatal(err)
	}
	if _, err = f.h.ApplicationPool().Exec(f.ctx, `UPDATE sessions SET oidc_identity_id=NULL WHERE id=$1`, f.owner.ID); err != nil {
		t.Fatal(err)
	}
	if response := ownershipBrowserPost(f, path, `{"reason":"repair"}`, ""); response.Code != 403 {
		t.Fatalf("unproved session=%d %s", response.Code, response.Body.String())
	}
}

// Real HTTP apply must adopt explicit noops as well as creations; the immutable
// receipt, rather than a seeded projection, is the authority for browser refusal.
func TestCodeOwnershipHTTPApplyAdoptsNoopsAndRetainsOmissions(t *testing.T) {
	t.Parallel()
	f := newFleetApplyFixture(t)
	group := f.consoleGroup("Existing")
	key := "imported-staticgroup-" + group
	bundle := f.bundle(fleetconfig.Scope{Mode: "complete"}, applyResource{"StaticGroup", key, staticSpec("Existing")}, applyResource{"StaticGroup", "new-group", staticSpec("Created")})
	plan := f.planOf(bundle)
	if got := actions(plan); got[key] != "noop" || got["new-group"] != "create" {
		t.Fatalf("adoption plan: %v", got)
	}
	body := applyBody(bundle, plan)
	applied := f.post("apply", f.apply.Secret, "ownership-adopt-0001", body, nil)
	if applied.Code != http.StatusOK {
		t.Fatalf("apply=%d %s", applied.Code, applied.Body.String())
	}
	var receipt fleetconfig.ApplyReceipt
	if err := json.Unmarshal(applied.Body.Bytes(), &receipt); err != nil {
		t.Fatal(err)
	}
	read, err := f.groups.Read(f.ctx, f.owner.UserID, f.owner.ID, group)
	if err != nil || read.Group.Ownership == nil {
		t.Fatalf("successful noop apply did not adopt: %+v %v", read.Group.Ownership, err)
	}
	m := read.Group.Ownership
	if m.State != "code-owned" || m.Drift != "in-sync" || m.ResourceKey != key || m.ReceiptID != receipt.ReceiptID || m.TokenID != f.apply.Token.ID || m.SourceRevision != receipt.SourceRevision || m.BundleDigest != receipt.BundleDigest {
		t.Fatalf("receipt attribution: %+v receipt=%+v", m, receipt)
	}
	var created string
	if err = f.h.ApplicationPool().QueryRow(f.ctx, `SELECT resource_id::text FROM fleet_config_resource_keys WHERE resource_key='new-group'`).Scan(&created); err != nil {
		t.Fatal(err)
	}
	newRead, err := f.groups.Read(f.ctx, f.owner.UserID, f.owner.ID, created)
	if err != nil || newRead.Group.Ownership == nil || newRead.Group.Ownership.ReceiptID != receipt.ReceiptID {
		t.Fatalf("created adoption: %+v %v", newRead.Group.Ownership, err)
	}
	signInOwnershipBrowser(t, f, f.owner)
	f.router = f.composeWith(false, func(config *httpapi.RouterConfig) {
		configureOwnershipGroupRoutes(t, f, config)
		config.CodeOwnership = &httpapi.CodeOwnershipRoutesConfig{Sessions: ownerWaveTwoSessionsStub{session: f.owner}, Service: codeownership.NewService(f.h.ApplicationPool()), ExpectedOrigin: "https://console.example.test"}
	})
	blocked := ownershipBrowserPost(f, "/api/v1/device-groups/"+group+"/revisions", `{"name":"Changed","endpointIds":[]}`, "ownership-browser-0001")
	requireCodeOwnedResponse(t, blocked, key, receipt.SourceRevision)
	// Omission is neither deletion nor release, even in a complete-scope apply.
	omitted := f.bundle(fleetconfig.Scope{Mode: "complete"})
	response := f.post("apply", f.apply.Secret, "ownership-omit-0001", applyBody(omitted, f.planOf(omitted)), nil)
	if response.Code != http.StatusOK {
		t.Fatalf("omission=%d %s", response.Code, response.Body.String())
	}
	retained, err := f.groups.Read(f.ctx, f.owner.UserID, f.owner.ID, group)
	if err != nil || retained.Group.Ownership == nil || *retained.Group.Ownership != *m {
		t.Fatalf("omission changed ownership: %+v %v", retained.Group.Ownership, err)
	}
	// An unrelated unmanaged group in the same section remains editable over HTTP.
	unmanaged := f.consoleGroup("Unmanaged")
	editable := ownershipBrowserPost(f, "/api/v1/device-groups/"+unmanaged+"/revisions", `{"name":"Edited","endpointIds":[]}`, "ownership-browser-0002")
	if editable.Code != http.StatusOK {
		t.Fatalf("unmanaged edit=%d %s", editable.Code, editable.Body.String())
	}
	replayed := f.post("apply", f.apply.Secret, "ownership-adopt-0001", body, nil)
	if replayed.Code != http.StatusOK || replayed.Header().Get("Idempotency-Replayed") != "true" || !bytes.Equal(replayed.Body.Bytes(), applied.Body.Bytes()) {
		t.Fatalf("receipt replay=%d %s", replayed.Code, replayed.Body.String())
	}
	// The plan observes ownership generation even when domain bytes are unchanged.
	stale := f.planOf(bundle)
	suspendPath := "/api/v1/fleet-config/ownership/group/" + group + "/suspend"
	if _, err = f.h.MigrationPool().Exec(f.ctx, `REVOKE INSERT ON fleet_config_ownership_suspensions FROM brewmdm_app`); err != nil {
		t.Fatal(err)
	}
	failed := ownershipBrowserPost(f, suspendPath, `{"reason":"Emergency correction"}`, "")
	if failed.Code != 503 {
		t.Fatalf("audit failure=%d %s", failed.Code, failed.Body.String())
	}
	still, err := f.groups.Read(f.ctx, f.owner.UserID, f.owner.ID, group)
	if err != nil || still.Group.Ownership.State != "code-owned" || still.Group.Ownership.Version != m.Version {
		t.Fatalf("audit failure changed ownership: %+v %v", still.Group.Ownership, err)
	}
	if _, err = f.h.MigrationPool().Exec(f.ctx, `GRANT INSERT ON fleet_config_ownership_suspensions TO brewmdm_app`); err != nil {
		t.Fatal(err)
	}
	suspended := ownershipBrowserPost(f, suspendPath, `{"reason":"Emergency correction"}`, "")
	if suspended.Code != 200 {
		t.Fatalf("suspension=%d %s", suspended.Code, suspended.Body.String())
	}
	var audits int
	if err = f.h.ApplicationPool().QueryRow(f.ctx, `SELECT count(*) FROM fleet_config_ownership_suspensions WHERE actor_user_id=$1 AND session_id=$2 AND receipt_id=$3 AND reason='Emergency correction'`, f.owner.UserID, f.owner.ID, receipt.ReceiptID).Scan(&audits); err != nil || audits != 1 {
		t.Fatalf("audit=%d %v", audits, err)
	}
	requireApplyError(t, f.post("apply", f.apply.Secret, "ownership-stale-0001", applyBody(bundle, stale), nil), 409, "stale-plan")
	// An old receipt is immutable history, not authority to resume ownership.
	replayed = f.post("apply", f.apply.Secret, "ownership-adopt-0001", body, nil)
	if replayed.Code != 200 || !bytes.Equal(replayed.Body.Bytes(), applied.Body.Bytes()) {
		t.Fatalf("old receipt=%d %s", replayed.Code, replayed.Body.String())
	}
	still, err = f.groups.Read(f.ctx, f.owner.UserID, f.owner.ID, group)
	if err != nil || still.Group.Ownership.State != "suspended" || still.Group.Ownership.Drift != "suspended" {
		t.Fatalf("old receipt readopted: %+v %v", still.Group.Ownership, err)
	}
	edit := ownershipBrowserPost(f, "/api/v1/device-groups/"+group+"/revisions", `{"name":"Emergency edit","endpointIds":[]}`, "ownership-edit-0001")
	if edit.Code != 200 {
		t.Fatalf("suspended edit=%d %s", edit.Code, edit.Body.String())
	}
	drift, err := f.groups.Read(f.ctx, f.owner.UserID, f.owner.ID, group)
	if err != nil || drift.Group.Ownership.Drift != "different" {
		t.Fatalf("canonical drift: %+v %v", drift.Group.Ownership, err)
	}
	fresh := f.post("apply", f.apply.Secret, "ownership-readopt-0001", applyBody(bundle, f.planOf(bundle)), nil)
	if fresh.Code != 200 {
		t.Fatalf("readoption=%d %s", fresh.Code, fresh.Body.String())
	}
	readopted, err := f.groups.Read(f.ctx, f.owner.UserID, f.owner.ID, group)
	if err != nil || readopted.Group.Ownership.State != "code-owned" || readopted.Group.Ownership.Drift != "in-sync" || readopted.Group.Ownership.ReceiptID == m.ReceiptID {
		t.Fatalf("fresh adoption: %+v %v", readopted.Group.Ownership, err)
	}
	requireCodeOwnedResponse(t, ownershipBrowserPost(f, "/api/v1/device-groups/"+group+"/revisions", `{"name":"Forbidden again","endpointIds":[]}`, "ownership-forbid-0001"), key, receipt.SourceRevision)
}

func configureOwnershipGroupRoutes(t *testing.T, f *fleetApplyFixture, config *httpapi.RouterConfig) {
	t.Helper()
	limits, err := adminapi.LimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	config.BrowserOrigin = "https://console.example.test"
	config.BrowserSessions = auth.NewStore(f.h.ApplicationPool())
	config.DeviceGroups = &httpapi.DeviceGroupRoutesConfig{Sessions: ownerWaveTwoSessionsStub{session: f.owner}, Service: f.groups, ExpectedOrigin: "https://console.example.test", IngressBytes: limits.ResponseBytes, CursorUTF8Bytes: limits.CursorUTF8Bytes, ResponseBytes: limits.ResponseBytes, NameUTF8Bytes: limits.DeviceGroupNameUTF8Bytes, DescriptionUTF8Bytes: limits.DeviceGroupDescriptionUTF8Bytes, MaximumTargets: 100}
}

var ownershipSessionToken, ownershipCSRFToken = bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32)

// signInOwnershipBrowser gives person the cookies ownershipBrowserPost sends,
// and takes them from whoever held them. The router checks them itself, so the
// session it admits has to be the one the route stubs answer with.
func signInOwnershipBrowser(t *testing.T, f *fleetApplyFixture, person auth.Session) {
	t.Helper()
	token := profileRemovalHTTPDigest("brewmdm.session-token/v1", ownershipSessionToken)
	csrf := profileRemovalHTTPDigest("brewmdm.session-csrf/v1", ownershipCSRFToken)
	if _, err := f.h.ApplicationPool().Exec(f.ctx, `UPDATE sessions SET token_digest=sha256(convert_to('token '||id::text,'UTF8')),csrf_digest=sha256(convert_to('csrf '||id::text,'UTF8')) WHERE token_digest=$1 AND id<>$2`, token[:], person.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := f.h.ApplicationPool().Exec(f.ctx, `UPDATE sessions SET token_digest=$2,csrf_digest=$3 WHERE id=$1`, person.ID, token[:], csrf[:]); err != nil {
		t.Fatal(err)
	}
}

func ownershipBrowserPost(f *fleetApplyFixture, path, body, key string, mutations ...func(*http.Request)) *httptest.ResponseRecorder {
	f.t.Helper()
	r := httptest.NewRequest(http.MethodPost, "https://console.example.test"+path, bytes.NewBufferString(body))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Origin", "https://console.example.test")
	r.Header.Set("Sec-Fetch-Site", "same-origin")
	r.Header.Set("Sec-Fetch-Mode", "cors")
	if key != "" {
		r.Header.Set("Idempotency-Key", key)
	}
	addBrowserSessionCredentials(r, ownershipSessionToken, ownershipCSRFToken)
	for _, mutate := range mutations {
		mutate(r)
	}
	w := httptest.NewRecorder()
	f.router.ServeHTTP(w, r)
	return w
}

func requireCodeOwnedResponse(t *testing.T, response *httptest.ResponseRecorder, key, source string) {
	t.Helper()
	var body map[string]string
	if response.Code != http.StatusConflict || response.Header().Get("Cache-Control") != "no-store" || response.Header().Get("Content-Type") != "application/json" || json.Unmarshal(response.Body.Bytes(), &body) != nil || len(body) != 3 || body["error"] != "code-owned" || body["resourceKey"] != key || body["sourceRevision"] != source {
		t.Fatalf("unstable code-owned response: %d %s", response.Code, response.Body.String())
	}
}

func TestCodeOwnershipBrewfileUsesActualApplyAndCanonicalHTTPRead(t *testing.T) {
	t.Parallel()
	f := newFleetApplyFixture(t)
	f.endpoint()
	id := f.consoleBrewfile("Managed", "brew \"git\"\n")
	credentials := removalBrowserCredentials(f)
	f.router = f.composeWith(false, func(config *httpapi.RouterConfig) {
		config.Brewfiles = &httpapi.BrewfileRoutesConfig{Sessions: auth.NewStore(f.h.ApplicationPool()), Service: brewfile.NewService(f.h.ApplicationPool(), f.policy), ExpectedOrigin: "https://console.example.test"}
		config.CodeOwnership = &httpapi.CodeOwnershipRoutesConfig{Sessions: auth.NewStore(f.h.ApplicationPool()), Service: codeownership.NewService(f.h.ApplicationPool()), ExpectedOrigin: "https://console.example.test"}
	})
	browser := func(method, path, body, key string) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(method, "https://console.example.test"+path, strings.NewReader(body))
		if method != http.MethodGet {
			r.Header.Set("Content-Type", "application/json")
		}
		r.Header.Set("Origin", "https://console.example.test")
		r.Header.Set("Sec-Fetch-Site", "same-origin")
		r.Header.Set("Sec-Fetch-Mode", "cors")
		addBrowserSessionCredentials(r, credentials.SessionToken, credentials.CSRFToken)
		if key != "" {
			r.Header.Set("Idempotency-Key", key)
		}
		w := httptest.NewRecorder()
		f.router.ServeHTTP(w, r)
		return w
	}
	read := func() brewfile.Set {
		t.Helper()
		w := browser(http.MethodGet, "/api/v1/brewfiles", "", "")
		if w.Code != http.StatusOK || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("list=%d %s", w.Code, w.Body.String())
		}
		var body struct {
			Items []brewfile.Set `json:"items"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		for _, item := range body.Items {
			if item.ID == id {
				return item
			}
		}
		t.Fatal("Brewfile absent from actual GET")
		return brewfile.Set{}
	}
	activatePath := "/api/v1/brewfiles/" + id + "/activate"
	initial := browser(http.MethodPost, activatePath, `{"expectedRevision":0}`, "managed-brew-activate-before")
	if initial.Code != http.StatusOK {
		t.Fatalf("initial activation=%d %s", initial.Code, initial.Body.String())
	}
	key := "imported-brewfile-" + id
	bundle := f.bundle(fleetconfig.Scope{Mode: "complete"}, applyResource{"Brewfile", key, removalSpec("Managed", "git")})
	plan := f.planOf(bundle)
	if actions(plan)[key] != "noop" {
		t.Fatalf("expected canonical noop: %+v", plan.Entries)
	}
	body := applyBody(bundle, plan)
	applied := f.post("apply", f.apply.Secret, "ownership-brew-adopt-0001", body, nil)
	if applied.Code != http.StatusOK {
		t.Fatalf("adoption=%d %s", applied.Code, applied.Body.String())
	}
	var receipt fleetconfig.ApplyReceipt
	if err := json.Unmarshal(applied.Body.Bytes(), &receipt); err != nil {
		t.Fatal(err)
	}
	owned := read()
	if owned.Ownership == nil || owned.Ownership.State != "code-owned" || owned.Ownership.Drift != "in-sync" || owned.Ownership.ReceiptID != receipt.ReceiptID || owned.Ownership.TokenID != f.apply.Token.ID {
		t.Fatalf("noop adoption/canonical snapshot=%+v", owned.Ownership)
	}
	// Even replaying a pre-adoption console activation may not bypass ownership.
	requireCodeOwnedResponse(t, browser(http.MethodPost, activatePath, `{"expectedRevision":0}`, "managed-brew-activate-before"), key, receipt.SourceRevision)
	stale := f.planOf(bundle)
	suspended := browser(http.MethodPost, "/api/v1/fleet-config/ownership/brewfile/"+id+"/suspend", `{"reason":"Emergency correction"}`, "")
	if suspended.Code != http.StatusOK {
		t.Fatalf("suspend=%d %s", suspended.Code, suspended.Body.String())
	}
	requireApplyError(t, f.post("apply", f.apply.Secret, "ownership-brew-stale-0001", applyBody(bundle, stale), nil), 409, "stale-plan")
	replay := f.post("apply", f.apply.Secret, "ownership-brew-adopt-0001", body, nil)
	if replay.Code != http.StatusOK || !bytes.Equal(replay.Body.Bytes(), applied.Body.Bytes()) {
		t.Fatalf("old receipt=%d %s", replay.Code, replay.Body.String())
	}
	if got := read(); got.Ownership.State != "suspended" || got.Ownership.Drift != "suspended" {
		t.Fatalf("old replay resumed: %+v", got.Ownership)
	}
	// There is no browser revision endpoint at this source revision. Exercise
	// the existing caller-owned domain update under real session authority,
	// without presenting that as console-edit reachability.
	if err := store.WithTx(f.ctx, f.h.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
		now, err := store.DatabaseNow(f.ctx, tx)
		if err != nil {
			return err
		}
		if err := auth.RequireFreshNativeOwnerSession(f.ctx, tx, uuid.MustParse(f.owner.UserID), uuid.MustParse(f.owner.ID), now); err != nil {
			return err
		}
		_, err = f.brews.UpdateTx(f.ctx, tx, uuid.MustParse(f.owner.UserID), uuid.MustParse(id), brewfile.CreateInput{Name: "Emergency", Source: "brew \"jq\"\n"})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if got := read(); got.Ownership.Drift != "different" {
		t.Fatalf("canonical source drift lost: %+v", got.Ownership)
	}
	fresh := f.post("apply", f.apply.Secret, "ownership-brew-readopt-0001", applyBody(bundle, f.planOf(bundle)), nil)
	if fresh.Code != http.StatusOK {
		t.Fatalf("fresh adoption=%d %s", fresh.Code, fresh.Body.String())
	}
	if got := read(); got.Ownership.State != "code-owned" || got.Ownership.Drift != "in-sync" || got.Ownership.ReceiptID == receipt.ReceiptID {
		t.Fatalf("fresh adoption missing: %+v", got.Ownership)
	}
}

func TestCodeOwnershipUnrepresentableStaticMemberNeverClaimsInSync(t *testing.T) {
	t.Parallel()
	f := newFleetApplyFixture(t)
	endpoint := f.endpoint()
	bundle := f.bundle(fleetconfig.Scope{Mode: "complete"}, applyResource{"StaticGroup", "member-proof", staticSpec("Tracked", endpoint)})
	applied := f.post("apply", f.apply.Secret, "ownership-member-0001", applyBody(bundle, f.planOf(bundle)), nil)
	if applied.Code != http.StatusOK {
		t.Fatalf("apply=%d %s", applied.Code, applied.Body.String())
	}
	var id string
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT resource_id::text FROM fleet_config_resource_keys WHERE resource_key='member-proof'`).Scan(&id); err != nil {
		t.Fatal(err)
	}
	before, err := f.groups.Read(f.ctx, f.owner.UserID, f.owner.ID, id)
	if err != nil || before.Group.Ownership == nil || before.Group.Ownership.Drift != "in-sync" {
		t.Fatalf("active source missing: %+v %v", before.Group.Ownership, err)
	}
	// Change an authoritative lifecycle input, not ownership or a receipt.
	if _, err := f.h.ApplicationPool().Exec(f.ctx, `UPDATE managed_endpoints SET status='revoked',revoked_at=clock_timestamp() WHERE id=$1`, endpoint); err != nil {
		t.Fatal(err)
	}
	request, err := json.Marshal(fleetconfig.ExportRequest{Scope: fleetconfig.Scope{Mode: "complete"}, SourceRevision: "0123456789abcdef0123456789abcdef01234567"})
	if err != nil {
		t.Fatal(err)
	}
	exported := f.post("export", f.export.Secret, "", request, nil)
	var refusal struct {
		Error string `json:"error"`
	}
	if err := json.Unmarshal(exported.Body.Bytes(), &refusal); err != nil {
		t.Fatal(err)
	}
	if exported.Code == http.StatusOK || refusal.Error != "unrepresentable-resource" {
		t.Fatalf("source control did not establish unrepresentability: %d %s", exported.Code, exported.Body.String())
	}
	after, err := f.groups.Read(f.ctx, f.owner.UserID, f.owner.ID, id)
	if err == nil && (after.Group.Ownership == nil || after.Group.Ownership.State != "code-owned" || after.Group.Ownership.Drift == "in-sync") {
		t.Fatalf("unrepresentable resource claimed in-sync/unmanaged: %+v", after.Group.Ownership)
	}
}

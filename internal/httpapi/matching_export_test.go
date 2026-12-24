package httpapi

import (
	"encoding/csv"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/apitoken"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/ownerread"
	"github.com/m7kni/brewmdm-control-plane/internal/runtimesettings"
)

func TestMatchingExportReportsPackageCap(t *testing.T) {
	t.Parallel()
	f := newReadScopeFixture(t, authz.Owner, true, apitoken.DefaultRateLimit, 1)
	f.seed()
	pool := f.h.ApplicationPool()
	if _, err := pool.Exec(f.ctx, `INSERT INTO homebrew_inventory_package_rollups (kind, tap_key, token, devices_installed, outdated_devices, as_of) VALUES ('formula', 'homebrew/core', 'z-fixture', 2, 0, clock_timestamp())`); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(f.ctx, `INSERT INTO homebrew_inventory_package_installation_rollups (kind, tap_key, token, installation) VALUES ('formula', 'homebrew/core', 'z-fixture', 'explicit')`); err != nil {
		t.Fatal(err)
	}
	request := f.browserRequest(http.MethodGet, "/api/v1/inventory/homebrew/package-rollups?kind=formula", nil)
	request.Header.Set("Accept", "text/csv")
	request.Header.Set("BrewMDM-Export-Columns", "identity")
	response := f.serve(request)
	if response.Code != http.StatusOK || response.Header().Get("Content-Type") != "text/csv" || response.Header().Get("BrewMDM-Export-Capped") != "true" || response.Header().Get("BrewMDM-Export-Rows") != "1" || response.Body.String() != "identity\nhomebrew/core/wget\n" {
		t.Fatalf("result did not retain the package read cap: %d %v %q", response.Code, response.Header(), response.Body.String())
	}
}

func TestMatchingExportKeepsDeviceListVisibility(t *testing.T) {
	t.Parallel()
	f := newReadScopeFixture(t, authz.Owner, true, apitoken.DefaultRateLimit, 1)
	at := time.Now().UTC().Add(-time.Hour)
	pool := f.h.ApplicationPool()
	settings := runtimesettings.NewStore(pool, runtimesettings.Shipped)
	if _, err := settings.Update(f.ctx, f.owner, "mdm.inventory.hideInactiveAfterDays", json.RawMessage(`30`), 0); err != nil {
		t.Fatal(err)
	}
	seedReadScopeDevice(f.ctx, t, f.h, f.owner.UserID, "matching-first", at)
	hidden := seedReadScopeDevice(f.ctx, t, f.h, f.owner.UserID, "matching-hidden", at.Add(time.Second))
	seedReadScopeDevice(f.ctx, t, f.h, f.owner.UserID, "matching-last", at.Add(2*time.Second))
	seedReadScopeDevice(f.ctx, t, f.h, f.owner.UserID, "outside-filter", at.Add(3*time.Second))
	for _, fixture := range []struct {
		query string
		args  []any
	}{
		{`INSERT INTO mdm_devices (device_channel_id) VALUES ('export-inactive')`, nil},
		{`INSERT INTO mdm_agent_device_correlations (id,device_channel_id,agent_device_id,status,confidence,evidence,evidence_digest,evaluated_at)
		VALUES (gen_random_uuid(),'export-inactive',$1,'verified','verified','{}',decode(repeat('ab',32),'hex'),clock_timestamp())`, []any{hidden}},
		{`INSERT INTO mdm_enrolments (id,normalised_id,device_channel_id,enrolment_type,topic,push_magic,token_hex,enabled,token_update_tally,last_seen_at)
		VALUES (gen_random_uuid(),'export-inactive','export-inactive','device','topic','magic','aa',true,1,$1)`, []any{at.AddDate(0, 0, -400)}},
	} {
		if _, err := pool.Exec(f.ctx, fixture.query, fixture.args...); err != nil {
			t.Fatal(err)
		}
	}
	const base = "/api/v1/devices?sort=createdAt&direction=asc&status=active&search="
	// Prove the hidden-only filter really finds a classified source row before
	// testing its omission. An empty or mis-seeded source is not a valid control.
	response := f.serve(f.browserRequest(http.MethodGet, base+"matching-hidden", nil))
	var source ownerread.DevicePage
	if err := json.NewDecoder(response.Body).Decode(&source); err != nil || response.Code != http.StatusOK || len(source.Items) != 1 {
		t.Fatalf("hidden source read = %d, %d rows, decode error %v", response.Code, len(source.Items), err)
	}
	mdm := source.Items[0].MDMEnrolment
	if source.Items[0].ID != hidden || mdm == nil || mdm.Inactivity == nil || !mdm.Inactivity.HiddenByDefault {
		t.Fatal("the authorised read did not classify the seeded device as hidden")
	}

	for _, tc := range []struct {
		search string
		names  []string
	}{
		{"matching-", []string{"matching-first", "matching-last"}},
		{"matching-last", []string{"matching-last"}},
		{"matching-hidden", nil},
		{"no-record", nil},
		{"matching-&showHidden=1", []string{"matching-first", "matching-hidden", "matching-last"}},
		{"matching-hidden&showHidden=1", []string{"matching-hidden"}},
		{"no-record&showHidden=1", nil},
	} {
		t.Run(tc.search, func(t *testing.T) {
			request := f.browserRequest(http.MethodGet, base+tc.search, nil)
			request.Header.Set("Accept", "text/csv")
			request.Header.Set("BrewMDM-Export-Columns", "platform,name")
			response := f.serve(request)
			if response.Code != http.StatusOK || response.Header().Get("Content-Type") != "text/csv" || response.Header().Get("BrewMDM-Export-Capped") != "false" {
				t.Fatalf("device export = %d %v %q; want uncapped CSV", response.Code, response.Header(), response.Body.String())
			}
			want := "platform,name\n"
			for _, name := range tc.names {
				want += "macos," + name + "\n"
			}
			if got := response.Body.String(); got != want {
				t.Errorf("CSV = %q; want %q", got, want)
			}
			if count := response.Header().Get("BrewMDM-Export-Rows"); count != strconv.Itoa(len(tc.names)) {
				t.Errorf("reported row count = %q; want %d data rows", count, len(tc.names))
			}
		})
	}

	const showHiddenPath = "/api/v1/devices?showHidden=1"
	withoutCSRF := f.browserRequest(http.MethodGet, showHiddenPath, nil)
	withoutCSRF.Header.Del("X-CSRF-Token")
	scoped := bearerRequest(http.MethodGet, showHiddenPath, f.mint("fleet:read"))
	for _, tc := range []struct {
		name    string
		request *http.Request
		csv     bool
		status  int
	}{
		{"without CSRF", withoutCSRF, true, http.StatusUnauthorized},
		{"scoped credential", scoped, true, http.StatusBadRequest},
		{"JSON list", f.browserRequest(http.MethodGet, showHiddenPath, nil), false, http.StatusBadRequest},
		{"duplicate flag", f.browserRequest(http.MethodGet, showHiddenPath+"&showHidden=1", nil), true, http.StatusBadRequest},
		{"non-canonical flag", f.browserRequest(http.MethodGet, "/api/v1/devices?showHidden=true", nil), true, http.StatusBadRequest},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.csv {
				tc.request.Header.Set("Accept", "text/csv")
			}
			response := f.serve(tc.request)
			if response.Code != tc.status || response.Header().Get("BrewMDM-Export-Rows") != "" {
				t.Fatalf("refused export = %d %v; want %d without CSV metadata", response.Code, response.Header(), tc.status)
			}
		})
	}
}

func TestMatchingExportTraversesAuthorisedDevicePages(t *testing.T) {
	t.Parallel()
	f := newReadScopeFixture(t, authz.Owner, true, apitoken.DefaultRateLimit, 1)
	at := time.Now().Add(-time.Hour)
	first := seedReadScopeDevice(f.ctx, t, f.h, f.owner.UserID, "=fixture-export-a", at)
	second := seedReadScopeDevice(f.ctx, t, f.h, f.owner.UserID, "fixture-export-b", at.Add(time.Second))
	seedReadScopeDevice(f.ctx, t, f.h, f.owner.UserID, "not-a-match", at.Add(2*time.Second))

	check := func(request *http.Request, columns string, want [][]string) {
		t.Helper()
		request.Header.Set("Accept", "text/csv")
		request.Header.Set("BrewMDM-Export-Columns", columns)
		response := f.serve(request)
		if response.Code != http.StatusOK || response.Header().Get("Content-Type") != "text/csv" {
			t.Fatalf("matching export returned %d %q, want CSV", response.Code, response.Header().Get("Content-Type"))
		}
		if response.Header().Get("BrewMDM-Export-Rows") != "2" || response.Header().Get("BrewMDM-Export-Capped") != "false" {
			t.Fatal("expected two exported rows and no cap")
		}
		got, err := csv.NewReader(response.Body).ReadAll()
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Fatalf("CSV = %v, %v; want %v", got, err, want)
		}
	}
	const base = "/api/v1/devices?sort=createdAt&direction=asc"
	check(f.browserRequest(http.MethodGet, base+"&search=fixture-export", nil), "name,id", [][]string{{"name", "id"}, {"'=fixture-export-a", first}, {"fixture-export-b", second}})

	fleet := f.mint("fleet:read")
	request := bearerRequest(http.MethodGet, base+"&search=fixture-export", fleet)
	request.Header.Set("Accept", "text/csv")
	if response := f.serve(request); response.Code != http.StatusBadRequest {
		t.Fatalf("scoped export accepted a browser-only search: %d", response.Code)
	}
	request = bearerRequest(http.MethodGet, base, fleet)
	request.Header.Set("Accept", "text/csv")
	request.Header.Set("BrewMDM-Export-Columns", "name")
	if response := f.serve(request); response.Code != http.StatusBadRequest || strings.Contains(response.Body.String(), "fixture-export") {
		t.Fatalf("scoped export accepted a withheld field: %d", response.Code)
	}
	request = bearerRequest(http.MethodGet, base, f.mint("policy:read"))
	request.Header.Set("Accept", "text/csv")
	if response := f.serve(request); response.Code != http.StatusForbidden {
		t.Fatalf("wrong scope export = %d, want forbidden", response.Code)
	}
	request = bearerRequest(http.MethodGet, base, fleet)
	request.Header.Set("Accept", "text/csv")
	request.Header.Set("BrewMDM-Export-Columns", "id,platform")
	response := f.serve(request)
	if response.Code != http.StatusOK || strings.Contains(response.Body.String(), "fixture-export") || strings.Contains(response.Body.String(), "withheld-placement-marker") {
		t.Fatalf("scoped CSV did not preserve the masked projection: %d", response.Code)
	}
	rows, err := csv.NewReader(response.Body).ReadAll()
	if err != nil || len(rows) != 4 || !reflect.DeepEqual(rows[1], []string{first, "macos"}) || !reflect.DeepEqual(rows[2], []string{second, "macos"}) {
		t.Fatalf("scoped CSV did not traverse all three pages: %v, %v", rows, err)
	}
}

func TestMatchingExportProtectsCSVText(t *testing.T) {
	got, err := matchingRecord(map[string]any{"name": " \tlabel", "placement": "\ufeff=1", "count": -3}, []string{"name", "placement", "count"})
	want := []string{"' \tlabel", "'\ufeff=1", "-3"}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("got %q, %v, want %q", got, err, want)
	}
}

func TestMatchingExportQuotesRegionalSeparators(t *testing.T) {
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	writeMatchingCSV(w, r, "devices", "", 1024, []string{"name"}, func(string) (matchingPage[map[string]string], error) {
		return matchingPage[map[string]string]{items: []map[string]string{{"name": "studio;=1"}}}, nil
	}, func(http.ResponseWriter, error) { t.Fatal("unexpected failure") })
	if w.Code != http.StatusOK || w.Body.String() != "name\n\"studio;=1\"\n" {
		t.Fatalf("matching output = %d %q", w.Code, w.Body.String())
	}
}

func TestLinuxDeviceExportOmitsMacUpdateRing(t *testing.T) {
	t.Parallel()
	f := newReadScopeFixture(t, authz.Owner, true, apitoken.DefaultRateLimit, 1)
	seedReadScopeDevice(f.ctx, t, f.h, f.owner.UserID, "Mac", time.Now().UTC())
	if _, err := f.h.ApplicationPool().Exec(f.ctx, `INSERT INTO managed_endpoints
		(id,name,endpoint_update_variant,status,created_at,enrollment_approving_owner_user_id,platform,homebrew_prefix)
		VALUES (gen_random_uuid(),'Linux lab','production','active',now(),$1,'linux','/home/linuxbrew/.linuxbrew')`, f.owner.UserID); err != nil {
		t.Fatal(err)
	}
	for platform, want := range map[string]string{"linux": "linux,Linux lab,\n", "macos": "macos,Mac,broad\n"} {
		request := f.browserRequest(http.MethodGet, "/api/v1/devices?platform="+platform, nil)
		request.Header.Set("Accept", "text/csv")
		request.Header.Set("BrewMDM-Export-Columns", "platform,name,updateRing")
		response := f.serve(request)
		if response.Code != http.StatusOK || response.Body.String() != "platform,name,updateRing\n"+want {
			t.Errorf("%s device CSV = %d %q", platform, response.Code, response.Body.String())
		}
	}
}

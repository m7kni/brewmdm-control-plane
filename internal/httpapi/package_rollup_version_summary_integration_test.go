package httpapi

import (
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/apitoken"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
)

// The Software list shows each package's version spread. It must get that from
// the list read itself, not from one detail read per listed package.
func TestPackageRollupListIncludesVersionSummariesOnRequest(t *testing.T) {
	t.Parallel()
	// Three is both the package page and the number of devices summarised.
	f := newReadScopeFixture(t, authz.Owner, true, apitoken.DefaultRateLimit, 3)
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := f.h.ApplicationPool().Exec(f.ctx, query, args...); err != nil {
			t.Fatal(err)
		}
	}
	at := time.Date(2026, time.October, 25, 2, 0, 0, 0, time.UTC)
	rollup := func(token string, devices int) {
		t.Helper()
		exec(`INSERT INTO homebrew_inventory_package_rollups (kind,tap_key,token,devices_installed,outdated_devices,as_of) VALUES ('formula','homebrew/core',$1,$2,0,$3)`, token, devices, at)
		exec(`INSERT INTO homebrew_inventory_package_installation_rollups (kind,tap_key,token,installation) VALUES ('formula','homebrew/core',$1,'explicit')`, token)
	}
	rollup("broken", 1)
	// A rollup with no current package rows has nothing to summarise.
	rollup("ghost", 1)
	rollup("wget", 4)

	for index, facts := range []string{
		`{"installed":[{"version":"3.5.2"},{"version":"3.5.2"},{"version":"3.4.1"}],"currentVersion":"3.5.2"}`,
		`{"installed":[{"version":"3.5.2"}],"currentVersion":"3.5.2"}`,
		`{"installed":[{"version":"3.4.1"}],"currentVersion":null}`,
		// Beyond the summarised devices: endpoint names order the rows.
		`{"installed":[{"version":"9.9"}],"currentVersion":"9.9"}`,
	} {
		name := string(rune('a'+index)) + "-mac"
		device := seedReadScopeDevice(f.ctx, t, f.h, f.owner.UserID, name, time.Now().Add(-time.Hour))
		observation := uuid.New()
		exec(`INSERT INTO homebrew_inventory_evidence_descriptors (device_id,evidence_digest,codec,raw_byte_length,created_at) VALUES ($1,decode('ff','hex'),'gzip',1,now())`, device)
		exec(`INSERT INTO homebrew_inventory_observations (device_id,observation_id,collected_at,accepted_at,last_seen_collected_at,last_seen_accepted_at,agent_version,homebrew_version,content_hash,evidence_digest,became_current,projection_outcome)
			VALUES ($1,$2,now(),now(),now(),now(),'test','test','fixture',decode('ff','hex'),true,'baseline')`, device, observation)
		insert := `INSERT INTO device_homebrew_inventory_current_packages (device_id,kind,tap_key,token,observation_id,first_observed_at,facts) VALUES ($1,'formula','homebrew/core',$2,$3,now(),$4::jsonb)`
		exec(insert, device, "wget", observation, facts)
		if index == 0 {
			exec(insert, device, "broken", observation, `{"installed":[]}`)
		}
	}

	const path = "/api/v1/inventory/homebrew/package-rollups?kind=formula"
	list := func(query string) map[string]json.RawMessage {
		t.Helper()
		response := f.serve(f.browserRequest(http.MethodGet, path+query, nil))
		if response.Code != http.StatusOK {
			t.Fatalf("list%s = %d %s, want 200", query, response.Code, response.Body.String())
		}
		var page struct {
			Items []map[string]json.RawMessage `json:"items"`
		}
		if err := json.Unmarshal(response.Body.Bytes(), &page); err != nil {
			t.Fatal(err)
		}
		summaries := map[string]json.RawMessage{}
		for _, item := range page.Items {
			var identity string
			if err := json.Unmarshal(item["identity"], &identity); err != nil {
				t.Fatal(err)
			}
			summaries[identity] = item["versionSummary"]
		}
		if len(summaries) != 3 {
			t.Fatalf("list%s packages = %s", query, response.Body.String())
		}
		return summaries
	}

	got := list("&includeVersionSummaries=true")
	const want = `{"installed":[{"version":"3.4.1","endpointCount":2},{"version":"3.5.2","endpointCount":2}],"current":[{"version":"3.5.2","endpointCount":2}],"unknownCurrentEndpoints":1,"truncated":true}`
	if string(got["homebrew/core/wget"]) != want {
		t.Fatalf("wget version summary = %s, want %s", got["homebrew/core/wget"], want)
	}
	for _, identity := range []string{"homebrew/core/broken", "homebrew/core/ghost"} {
		if got[identity] != nil {
			t.Fatalf("%s version summary = %s, want none", identity, got[identity])
		}
	}
	for identity, summary := range list("") {
		if summary != nil {
			t.Fatalf("%s carried a version summary without being asked: %s", identity, summary)
		}
	}
	if response := f.serve(f.browserRequest(http.MethodGet, path+"&includeVersionSummaries=false", nil)); response.Code != http.StatusBadRequest {
		t.Fatalf("includeVersionSummaries=false = %d, want 400", response.Code)
	}
}

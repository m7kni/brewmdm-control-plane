package fleetbrewfilesuite

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/applebusiness"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/migrationwave"
)

// A full-access agent credential drives a migration wave from creation to
// close, on every route, with its writes attributed to its issuing Owner.
func TestAgentGrantCallsEveryMigrationWaveRoute(t *testing.T) {
	t.Parallel()
	kit := newAgentKit(t, func(kit *agentKit, config *httpapi.RouterConfig) {
		service, err := migrationwave.NewService(kit.pool, audit.NewPostgresAppender(), migrationwave.AppleBusiness{})
		if err != nil {
			t.Fatal(err)
		}
		config.MigrationWaves = &httpapi.MigrationWaveRoutesConfig{Sessions: kit.sessions, Service: service, ExpectedOrigin: agentKitOrigin}
	})
	const waves = "/api/v1/mdm/migration-waves"
	const route = waves + "/{waveId}"
	created := kit.bearer(kit.grant.Secret, http.MethodPost, waves, `{"name":"Agent pilot"}`, "")
	if created.Code != http.StatusCreated {
		t.Fatalf("create = %d %s, want 201", created.Code, created.Body)
	}
	var made struct{ Wave migrationwave.Wave }
	kit.decode(created, &made)
	id := made.Wave.ID
	kit.attributed("POST "+waves, id)
	kit.domainEvent("POST "+waves, string(audit.MDMMigrationWaveCreated), id)

	for _, step := range []struct {
		method, path, pattern, body, want, event string
	}{
		{http.MethodPost, waves + "/" + id + "/devices", route + "/devices", `{"devices":[{"serialNumber":"syn-agent-1"},{"serialNumber":"SYN-AGENT-2"}]}`, `"applied":true`, string(audit.MDMMigrationWaveDevicesAdded)},
		{http.MethodGet, waves + "/" + id + "/devices", route + "/devices", "", `"serialNumber":"SYN-AGENT-1"`, ""},
		{http.MethodPost, waves + "/" + id + "/devices/remove", route + "/devices/remove", `{"serialNumbers":["SYN-AGENT-2"]}`, `"removed":["SYN-AGENT-2"]`, string(audit.MDMMigrationWaveDevicesRemoved)},
		{http.MethodPut, waves + "/" + id, route, `{"name":"Agent wave","note":null,"plannedDeadline":null,"expectedRevision":3}`, `"name":"Agent wave"`, string(audit.MDMMigrationWaveUpdated)},
		{http.MethodGet, waves + "/apple-business-devices", waves + "/apple-business-devices", "", `"observedAt":null`, ""},
		{http.MethodGet, waves, waves, "", `"deviceCount":1`, ""},
		{http.MethodGet, waves + "/" + id, route, "", `"reason":"apple-state-unknown"`, ""},
		{http.MethodPost, waves + "/" + id + "/close", route + "/close", `{}`, `"revision":5`, string(audit.MDMMigrationWaveClosed)},
	} {
		key := step.method + " " + step.pattern
		response := kit.bearer(kit.grant.Secret, step.method, step.path, step.body, "")
		if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), step.want) {
			t.Fatalf("%s = %d %s, want 200 with %s", key, response.Code, response.Body, step.want)
		}
		kit.lastUse(key)
		if step.event != "" {
			kit.attributed(key, id)
			kit.domainEvent(key, step.event, id)
		}
	}

	kit.decode(kit.bearer(kit.grant.Secret, http.MethodPost, waves, `{"name":"Text import"}`, ""), &made)
	imported := kit.request(http.MethodPost, waves+"/"+made.Wave.ID+"/devices", "serial_number\nSYN-AGENT-1\n", "")
	imported.Header.Set("Authorization", "Bearer "+kit.grant.Secret)
	imported.Header.Set("Content-Type", "text/csv")
	if got := kit.serve(imported); got.Code != http.StatusOK || !strings.Contains(got.Body.String(), `"added":[{"line":2,"serialNumber":"SYN-AGENT-1"}]`) {
		t.Fatalf("text import = %d %s, want the closed wave's serial number added", got.Code, got.Body)
	}

	for _, lost := range kit.lostOwnerGrants() {
		if w := kit.bearer(lost.Secret, http.MethodGet, waves, "", ""); w.Code != http.StatusForbidden && w.Code != http.StatusUnauthorized {
			t.Fatalf("list with a lost Owner = %d %s, want 403 or 401", w.Code, w.Body)
		}
	}
}

// A full-access agent credential asks Apple to act on a whole wave, and the
// recorded activity names the credential use. Apple's answers are synthetic.
func TestAgentGrantCancelsTheMigrationsOfAWave(t *testing.T) {
	t.Parallel()
	const server = "ab-srv-wave-1"
	posts := 0
	client := remainingABClient(t, func(request *http.Request) (*http.Response, error) {
		status, body := http.StatusOK, ""
		switch request.URL.Path {
		case "/auth/oauth2/token":
			body = `{"access_token":"synthetic-ab-token","token_type":"Bearer","scope":"business.api","expires_in":3600}`
		case "/v1/orgDevices/dev-wave-1":
			body = `{"data":{"type":"orgDevices","id":"dev-wave-1","attributes":{"mdmMigrationStatus":"REQUESTED"}}}`
		case "/v1/orgDevices/dev-wave-1/relationships/assignedServer":
			body = `{"data":{"type":"mdmServers","id":"` + server + `"}}`
		case "/v1/orgDeviceActivities":
			posts++
			status, body = http.StatusCreated, `{"data":{"type":"orgDeviceActivities","id":"ab-act-wave-1","attributes":{"status":"IN_PROGRESS"}}}`
		default:
			status, body = http.StatusNotFound, "{}"
		}
		return &http.Response{StatusCode: status, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(body))}, nil
	})
	kit := newAgentKit(t, func(kit *agentKit, config *httpapi.RouterConfig) {
		activities, err := applebusiness.NewActivityService(client, kit.pool, audit.NewPostgresAppender(), server)
		if err != nil {
			t.Fatal(err)
		}
		service, err := migrationwave.NewService(kit.pool, audit.NewPostgresAppender(), migrationwave.AppleBusiness{ServerID: server, Connected: func(context.Context) bool { return true }, Activities: activities})
		if err != nil {
			t.Fatal(err)
		}
		config.MigrationWaves = &httpapi.MigrationWaveRoutesConfig{Sessions: kit.sessions, Service: service, ExpectedOrigin: agentKitOrigin}
	})
	for _, seed := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO apple_business_sync_state(singleton,pass_generation,listing_complete_generation,listing_completed_at,linkage_server_id,linkage_complete_generation,linkage_completed_at) VALUES(true,1,1,clock_timestamp(),$1,1,clock_timestamp())`, []any{server}},
		{`INSERT INTO apple_business_org_devices(org_device_id,serial_number,product_family,first_observed_at,listed_generation,listed_at,linked_server_id,linked_generation,linked_at,migration_capable,migration_status,activation_lock_locked,detail_observed_at,detail_attempted_at) VALUES('dev-wave-1','SYN-WAVE-1','Mac',now()-interval '1 day',1,now()-interval '1 hour',$1,1,now()-interval '1 hour',true,'REQUESTED',false,now()-interval '1 hour',now()-interval '1 hour')`, []any{server}},
	} {
		if _, err := kit.h.MigrationPool().Exec(kit.ctx, seed.sql, seed.args...); err != nil {
			t.Fatal(err)
		}
	}
	const waves = "/api/v1/mdm/migration-waves"
	const route = "POST " + waves + "/{waveId}/apple-business-activities"
	var made struct{ Wave migrationwave.Wave }
	kit.decode(kit.bearer(kit.grant.Secret, http.MethodPost, waves, `{"name":"Agent wave"}`, ""), &made)
	path := waves + "/" + made.Wave.ID
	if added := kit.bearer(kit.grant.Secret, http.MethodPost, path+"/devices", `{"devices":[{"serialNumber":"SYN-WAVE-1"}]}`, ""); added.Code != http.StatusOK {
		t.Fatalf("add = %d %s, want 200", added.Code, added.Body)
	}
	const cancel = `{"type":"cancel","confirmedServerId":"` + server + `","expectedRevision":2}`
	response := kit.bearer(kit.grant.Secret, http.MethodPost, path+"/apple-business-activities", cancel, "")
	if response.Code != http.StatusAccepted || posts != 1 {
		t.Fatalf("cancel = %d %s after %d calls to Apple, want 202 after 1", response.Code, response.Body, posts)
	}
	var result migrationwave.ActivityResult
	kit.decode(response, &result)
	if result.Activity == nil || result.SubmittedDevices != 1 || result.RemainingDevices != 0 {
		t.Fatalf("result = %+v, want the one device submitted", result)
	}
	kit.attributed(route, result.Activity.ID)
	kit.domainEvent(route, string(audit.MDMAppleBusinessActivityRequested), result.Activity.ID)
	kit.domainEvent(route, string(audit.MDMAppleBusinessActivityResolved), result.Activity.ID)
	for _, lost := range kit.lostOwnerGrants() {
		if w := kit.bearer(lost.Secret, http.MethodPost, path+"/apple-business-activities", cancel, ""); w.Code != http.StatusForbidden && w.Code != http.StatusUnauthorized {
			t.Fatalf("cancel with a lost Owner = %d %s, want 403 or 401", w.Code, w.Body)
		}
	}
}

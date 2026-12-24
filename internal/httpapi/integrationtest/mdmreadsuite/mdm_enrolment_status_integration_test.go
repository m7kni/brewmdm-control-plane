package mdmreadsuite

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/deviceread"
)

func enrolmentStatusExec(t *testing.T, f *managementFixture) func(string, ...any) {
	t.Helper()
	return func(query string, args ...any) {
		t.Helper()
		if _, err := f.harness.MigrationPool().Exec(t.Context(), query, args...); err != nil {
			t.Fatal(err)
		}
	}
}

func mountedEnrolmentStatusReader(t *testing.T, f *managementFixture) func(uuid.UUID, int) map[string]json.RawMessage {
	t.Helper()
	pool := f.harness.ApplicationPool()
	service, err := deviceread.NewService(pool, deviceread.ProfileIdentity{Identifier: "app.brewmdm.enrollment", UUID: uuid.NewString()}, 100)
	if err != nil {
		t.Fatal(err)
	}
	router := chi.NewRouter()
	if err := httpapi.MountMDMDeviceRoutes(router, httpapi.MDMDeviceRoutesConfig{Sessions: auth.NewStore(pool), Service: service, ExpectedOrigin: ownerEnrollmentTestOrigin, ResponseBytes: 1 << 20}); err != nil {
		t.Fatal(err)
	}
	return func(target uuid.UUID, want int) map[string]json.RawMessage {
		t.Helper()
		req := mountedSyncRequest(f.identity)
		req.Method, req.URL.Path = http.MethodGet, "/api/v1/mdm/enrolments/"+target.String()
		req.Body, req.ContentLength = http.NoBody, 0
		req.Header.Del("Content-Type")
		req.Header.Del("Idempotency-Key")
		out := httptest.NewRecorder()
		router.ServeHTTP(out, req)
		if out.Code != want {
			t.Fatalf("enrolment GET = %d, want %d", out.Code, want)
		}
		for _, marker := range []string{"other-member", "hidden-", "mdm.push-token", "completed-file-count"} {
			if bytes.Contains(out.Body.Bytes(), []byte(marker)) {
				t.Fatalf("enrolment GET exposed excluded field %s", marker)
			}
		}
		if want != http.StatusOK {
			return nil
		}
		var detail deviceread.EnrolmentDetail
		if err := json.Unmarshal(out.Body.Bytes(), &detail); err != nil {
			t.Fatal(err)
		}
		if len(detail.StatusFacts) != 0 {
			t.Fatal("unexpected iOS raw fallback")
		}
		facts := map[string]json.RawMessage{}
		if ch := detail.DeclarativeChannel; ch != nil {
			for _, fact := range ch.StatusFacts {
				if fact.ObservedAt.IsZero() || fact.Source == "" || facts[fact.Path] != nil {
					t.Fatalf("invalid fact %s", fact.Path)
				}
				facts[fact.Path] = fact.Value
			}
		}
		return facts
	}
}

func TestMountedEnrolmentDeviceStatus(t *testing.T) {
	t.Parallel()
	f := newManagementFixture(t)
	exec := enrolmentStatusExec(t, f)
	device, id := f.channel.DeviceChannelID, f.identity.enrolment
	exec(`UPDATE mdm_devices SET os_version='27.3' WHERE device_channel_id=$1`, device)
	user := newManagementUserChannel(t, f, uuid.NewString(), exec)
	const screen = "screensharing.connection.group.unresolved-connection"
	const caps = "management.client-capabilities"
	user.status(`{"StatusItems":{"` + screen + `":[{"identifier":"group","unresolved_connections":["other-member"]}]},"Errors":[]}`)
	// Keep the implicit capabilities report from enablement across this patch.
	f.status(`{"StatusItems":{
 "content-cache.info":{"cache-used":4096,"extension":{"server-token":"hidden-token"}},
 "content-cache.status":{"server-guid":"11111111-1111-4111-8111-111111111111","activated":true},
 "content-cache.parents":[{"identifier":"parent","healthy":true}],
 "content-cache.peers":[{"identifier":"peer","friendly":true}],
 "` + screen + `":[{"identifier":"group","unresolved_connections":["device-member"]}],
 "migration-assistant.state":"completed",
 "migration-assistant.report":{"completed-file-count":12,"source-user":"hidden-user","errors":["hidden-diagnostic"]},
 "mdm.push-token":"hidden-push","device.model.family":"Mac"},"Errors":[]}`)
	read := mountedEnrolmentStatusReader(t, f)
	read(user.identity.enrolment, http.StatusNotFound)
	facts := read(id, http.StatusOK)
	if !bytes.Contains(facts["content-cache.info"], []byte("4096")) {
		t.Fatal("enrolment Inventory omitted current Content Caching info")
	}
	for path, marker := range map[string]string{"content-cache.status": "activated", "content-cache.parents[parent]": "healthy", "content-cache.peers[peer]": "friendly", screen + "[group]": "device-member", caps: "supported-versions", "migration-assistant.state": "completed", "migration-assistant.report": `"completedFileCount":"12"`} {
		if !bytes.Contains(facts[path], []byte(marker)) {
			t.Fatalf("missing projected value for %s", path)
		}
	}
	if len(facts) != 8 {
		t.Fatalf("got %d facts, want only the eight eligible items", len(facts))
	}
	f.status(`{"StatusItems":{"` + screen + `":[{"identifier":"group","_removed":true}]},"Errors":[]}`)
	if got := read(id, http.StatusOK); got[screen+"[group]"] != nil || got["content-cache.info"] == nil {
		t.Fatal("partial removal did not isolate the group")
	}
	exec(`UPDATE mdm_devices SET os_version='26.0' WHERE device_channel_id=$1`, device)
	if got := read(id, http.StatusOK); len(got) != 1 || got[caps] == nil {
		t.Fatal("below-floor Mac retained cache or migration evidence")
	}
	exec(`UPDATE mdm_devices SET platform='tvos',model_family='Apple TV',operating_system='tvOS',os_version='27.3' WHERE device_channel_id=$1`, device)
	if got := read(id, http.StatusOK); len(got) != 1 || got[caps] == nil {
		t.Fatal("expected only current capabilities on Apple TV")
	}
	exec(`UPDATE mdm_devices SET platform='macos',model_family='Mac',operating_system='macOS' WHERE device_channel_id=$1`, device)
	exec(`UPDATE mdm_enrolments SET enrolment_type='user-enrollment-device',supervised=false WHERE id=$1`, id)
	if len(read(id, http.StatusOK)) != 0 {
		t.Fatal("User Enrollment exposed device status")
	}
	exec(`UPDATE mdm_enrolments SET enrolment_type='device',supervised=true,checked_out=true WHERE id=$1`, id)
	if len(read(id, http.StatusOK)) != 0 {
		t.Fatal("checked-out enrolment exposed device status")
	}
	exec(`UPDATE mdm_enrolments SET checked_out=false WHERE id=$1`, id)
	if read(id, http.StatusOK)["migration-assistant.report"] == nil {
		t.Fatal("missing current summary before generation change")
	}
	exec(`UPDATE mdm_devices SET authentication_generation=gen_random_uuid() WHERE device_channel_id=$1`, device)
	if len(read(id, http.StatusOK)) != 0 {
		t.Fatal("successor exposed previous device status")
	}
}

func TestMountedEnrolmentAppStatus(t *testing.T) {
	t.Parallel()
	f := newManagementFixture(t)
	exec := enrolmentStatusExec(t, f)
	device, id := f.channel.DeviceChannelID, f.identity.enrolment
	user := newManagementUserChannel(t, f, uuid.NewString(), exec)
	user.status(`{"StatusItems":{"mdm.app":[{"identifier":"other-member"}]},"Errors":[]}`)
	read := mountedEnrolmentStatusReader(t, f)
	read(user.identity.enrolment, http.StatusNotFound)
	target := func(platform, family, os, version string, supervised bool) {
		t.Helper()
		exec(`UPDATE mdm_devices SET platform=$2,model_family=$3,operating_system=$4,os_version=$5 WHERE device_channel_id=$1`, device, platform, family, os, version)
		exec(`UPDATE mdm_enrolments SET supervised=$2 WHERE id=$1`, id, supervised)
	}
	target("tvos", "Apple TV", "tvOS", "27.2", true)
	const app = "mdm.app[org.example.first]"
	const second = "mdm.app[org.example.second]"
	const eligibility = "enhanced-logging.noninteractive-eligibility"
	f.status(`{"StatusItems":{"mdm.app":[
 {"identifier":"org.example.first","name":"First","version":"52","short-version":"2.1","external-version-id":"987","state":"managed","_removed":false,"server-token":"hidden-token","extension":"hidden-extra","Name":"hidden-alias"},
 {"identifier":"org.example.second","state":"installing"},
 {"identifier":"hidden-bad","name":{"value":"hidden-data"}},
 {"identifier":"hidden-state","state":"not-a-state"}],
 "enhanced-logging.noninteractive-eligibility":false,"enhanced-logging.status":"hidden-status","enhanced-logging.applecare-token":"hidden-secret"},"Errors":[]}`)
	facts := read(id, http.StatusOK)
	if facts[app] == nil {
		t.Fatal("Inventory omitted current MDM app")
	}
	var value map[string]string
	if json.Unmarshal(facts[app], &value) != nil || len(value) != 6 || value["identifier"] != "org.example.first" || value["name"] != "First" || value["version"] != "52" || value["short-version"] != "2.1" || value["external-version-id"] != "987" || value["state"] != "managed" || string(facts[eligibility]) != "false" || facts[second] == nil {
		t.Fatal("expected closed app fields and explicit negative eligibility")
	}
	f.status(`{"StatusItems":{"mdm.app":[{"identifier":"org.example.second","state":"failed"}],"enhanced-logging.noninteractive-eligibility":true},"Errors":[]}`)
	if got := read(id, http.StatusOK); got[app] == nil || !bytes.Contains(got[second], []byte(`"failed"`)) || string(got[eligibility]) != "true" {
		t.Fatal("partial update lost a retained app or eligibility")
	}
	f.status(`{"StatusItems":{"mdm.app":[{"identifier":"org.example.second","_removed":true}]},"Errors":[]}`)
	for _, tc := range []struct {
		platform, family, os, version string
		supervised, wantApp           bool
	}{
		{"tvos", "Apple TV", "tvOS", "27.1", true, true}, {"tvos", "Apple TV", "tvOS", "27.2", false, true}, {"tvos", "Apple TV", "tvOS", "15.9", true, false},
		{"visionos", "Apple Vision", "visionOS", "1.1", false, true}, {"visionos", "Apple Vision", "visionOS", "1.0", true, false},
		{"watchos", "Apple Watch", "watchOS", "10.0", true, true}, {"watchos", "Apple Watch", "watchOS", "10.0", false, false}, {"macos", "Mac", "macOS", "27.2", true, false},
	} {
		target(tc.platform, tc.family, tc.os, tc.version, tc.supervised)
		if got := read(id, http.StatusOK); (got[app] != nil) != tc.wantApp || got[second] != nil || got[eligibility] != nil {
			t.Fatalf("unexpected status after removal: %+v", tc)
		}
	}
	target("visionos", "Apple Vision", "visionOS", "27.2", false)
	exec(`UPDATE mdm_enrolments SET enrolment_type='user-enrollment-device' WHERE id=$1`, id)
	if len(read(id, http.StatusOK)) != 0 {
		t.Fatal("personal enrolment exposed app status")
	}
	exec(`UPDATE mdm_enrolments SET enrolment_type='device' WHERE id=$1`, id)
	target("tvos", "Apple TV", "tvOS", "27.2", true)
	f.status(`{"StatusItems":{"enhanced-logging.noninteractive-eligibility":"true"},"Errors":[]}`)
	if got := read(id, http.StatusOK); got[eligibility] != nil || got[app] == nil {
		t.Fatal("invalid eligibility survived or cleared an app")
	}
	f.status(`{"StatusItems":{"enhanced-logging.noninteractive-eligibility":false},"Errors":[]}`)
	exec(`UPDATE mdm_devices SET authentication_generation=gen_random_uuid() WHERE device_channel_id=$1`, device)
	if len(read(id, http.StatusOK)) != 0 {
		t.Fatal("successor exposed previous app or eligibility")
	}
}

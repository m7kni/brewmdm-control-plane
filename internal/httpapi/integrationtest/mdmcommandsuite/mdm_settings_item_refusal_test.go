package mdmcommandsuite

import (
	"encoding/json"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/commandorigin"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/checkin"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/deviceread"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/enrol"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/settings"
	"github.com/micromdm/plist"
)

// Apple devices acknowledge a Settings command even when they refuse the
// setting inside it: only the item says so. The command history must follow the
// item (#4539). The reply shape is the one an iPhone on iOS 27.0.1 sent.
func TestMDMSettingsItemRefusalReachesHistory(t *testing.T) {
	t.Parallel()
	h := startLedgerSchemaHarness(t)
	pool := h.ApplicationPool()
	token, csrf := seedSettingsDeliveryOwner(t, h)
	signature, err := mdmboundary.NewSignatureVerifier(5 * time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	verifier := settingsDeliveryVerifier{signature, enrol.NewPostgresIdentityStore(pool)}
	checkIn := checkin.NewPostgresService(pool, nil)
	checkIn.RequireIssuedIdentity()
	reads, err := deviceread.NewService(pool, deviceread.ProfileIdentity{Identifier: "app.brewmdm.enrollment", UUID: uuid.NewString()}, 100)
	if err != nil {
		t.Fatal(err)
	}
	limits, err := adminapi.LimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	sessions := auth.NewStore(pool)
	queue := command.NewPostgresQueue(pool).WithRequireIssuedIdentity(true)
	router, err := httpapi.NewRouter(httpapi.RouterConfig{
		ReleaseVersion: "test", Ready: mdmProfileOpenAPIReadiness{},
		MDM: &httpapi.MDMRoutesConfig{
			CheckIn: checkin.NewHandler(checkin.HandlerConfig{Verifier: verifier, Service: checkIn}),
			Connect: command.NewHandler(command.HandlerConfig{Verifier: verifier, Service: queue}),
			SCEP:    http.NotFoundHandler(),
		},
		MDMDevices:          &httpapi.MDMDeviceRoutesConfig{Sessions: sessions, Service: reads, ExpectedOrigin: ownerEnrollmentTestOrigin, Limits: limits, ResponseBytes: limits.ResponseBytes},
		MDMSettingsCommands: &httpapi.MDMSettingsCommandsRoutesConfig{Sessions: sessions, Service: settings.NewService(pool, audit.NewPostgresAppender()), ExpectedOrigin: ownerEnrollmentTestOrigin},
	})
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(router)
	defer server.Close()

	const device = "settings-item-refusal"
	phone, _ := newSettingsDeliverySigner(t, h, server, 8191, nil)
	settingsDeliveryCheckin(t, phone, device)
	ackSettingsDeliveryInventory(t, phone, device, true)
	var enrolment uuid.UUID
	if err := pool.QueryRow(t.Context(), `SELECT id FROM mdm_enrolments WHERE normalised_id=$1`, device).Scan(&enrolment); err != nil {
		t.Fatal(err)
	}
	base := "/api/v1/mdm/enrolments/" + enrolment.String()

	type historyRow struct {
		CommandUUID string `json:"commandUuid"`
		State       string
		Failure     *struct {
			Domain, Code *string
			Reason       string
		}
	}
	const privateText = "synthetic-private-device-text"
	history := func(t *testing.T, id string) historyRow {
		t.Helper()
		request := ownerLogRequestWithCredentials(http.MethodGet, base+"/commands?commandUuid="+id, nil, token, csrf)
		request.Header.Set("Sec-Fetch-Site", "same-origin")
		request.Header.Set("Sec-Fetch-Mode", "cors")
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		var page struct{ Commands []historyRow }
		if err := json.Unmarshal(response.Body.Bytes(), &page); response.Code != http.StatusOK || err != nil || len(page.Commands) != 1 || page.Commands[0].CommandUUID != id {
			t.Fatalf("command history = %d %s, err=%v", response.Code, response.Body, err)
		}
		if strings.Contains(response.Body.String(), privateText) {
			t.Fatal("command history disclosed device text")
		}
		return page.Commands[0]
	}
	offer := func(t *testing.T, id string) {
		t.Helper()
		var wire struct{ CommandUUID string }
		if err := plist.Unmarshal(settingsDeliveryConnect(t, phone, device, "Idle", "", http.StatusOK, false), &wire); err != nil || wire.CommandUUID != id {
			t.Fatalf("offered command %q, want %q, err=%v", wire.CommandUUID, id, err)
		}
	}
	answer := func(t *testing.T, id string, items ...map[string]any) {
		t.Helper()
		settingsDeliveryPut(t, phone.DoReportResultsAndFetchNext, map[string]any{"UDID": device, "Status": "Acknowledged", "CommandUUID": id, "Settings": items}, http.StatusOK, true)
	}
	refused := func(item string) map[string]any {
		return map[string]any{"Item": item, "Status": "Error", "ErrorChain": []map[string]any{{
			"ErrorCode": 28003, "ErrorDomain": "DMCSettingsErrorDomain",
			"LocalizedDescription": "The setting being applied is restricted. " + privateText, "USEnglishDescription": "The setting being applied is restricted. " + privateText,
		}}}
	}
	accepted := func(item string) map[string]any { return map[string]any{"Item": item, "Status": "Acknowledged"} }
	assertRefused := func(t *testing.T, id string, phrases ...string) {
		t.Helper()
		row := history(t, id)
		if row.State != "failed" || row.Failure == nil {
			t.Fatalf("refused Settings item: state=%s, want failed with a reason", row.State)
		}
		if row.Failure.Domain == nil || *row.Failure.Domain != "DMCSettingsErrorDomain" || row.Failure.Code == nil || *row.Failure.Code != "28003" {
			t.Fatalf("refused Settings item lost the device's domain or code: %+v", *row.Failure)
		}
		for _, phrase := range phrases {
			if !strings.Contains(strings.ToLower(row.Failure.Reason), phrase) {
				t.Fatalf("reason %q does not name %q", row.Failure.Reason, phrase)
			}
		}
	}

	t.Run("TimeZone", func(t *testing.T) {
		request := settingsCommandRequest(token, csrf, `{"command":"Settings","item":"TimeZone","timeZone":"Europe/London"}`, uuid.NewString())
		request.URL.Path = base + "/settings-commands"
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		var receipt settings.Receipt
		if err := json.Unmarshal(response.Body.Bytes(), &receipt); response.Code != http.StatusAccepted || err != nil {
			t.Fatalf("queue TimeZone = %d %s, err=%v", response.Code, response.Body, err)
		}
		id := receipt.CommandUUID.String()
		offer(t, id)
		answer(t, id, refused("TimeZone"))
		assertRefused(t, id, "time zone", "force automatic date and time")
		// Neither a repeated nor a contrary late answer changes the outcome.
		answer(t, id, refused("TimeZone"))
		answer(t, id, accepted("TimeZone"))
		assertRefused(t, id, "time zone", "force automatic date and time")
	})
	if t.Failed() {
		return
	}

	send := func(t *testing.T, items ...string) string {
		t.Helper()
		id := uuid.NewString()
		var wire []map[string]any
		for _, item := range items {
			wire = append(wire, map[string]any{"Item": item})
		}
		raw, err := plist.Marshal(map[string]any{"CommandUUID": id, "Command": map[string]any{"RequestType": "Settings", "Settings": wire}})
		if err != nil {
			t.Fatal(err)
		}
		if err := queue.Enqueue(t.Context(), commandorigin.Automatic("fixture"), command.QueueCommand{EnrolmentID: enrolment, UUID: id, RequestType: "Settings", Raw: raw, ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
			t.Fatal(err)
		}
		offer(t, id)
		return id
	}
	for item, phrase := range map[string]string{
		"DeviceName": "device name", "DataRoaming": "data roaming", "PersonalHotspot": "personal hotspot", "Bluetooth": "bluetooth",
		"Wallpaper": "wallpaper", "AppAnalytics": "app analytics", "DiagnosticSubmission": "diagnostic",
		"SharedDeviceConfiguration": "shared device configuration", "MDMOptions": "activation lock",
	} {
		t.Run(item, func(t *testing.T) {
			id := send(t, item)
			answer(t, id, refused(item))
			assertRefused(t, id, phrase, "restriction")
			if reason := history(t, id).Failure.Reason; strings.Contains(reason, "date and time") {
				t.Fatalf("%s blames the time zone restriction: %q", item, reason)
			}
		})
	}
	t.Run("one of several items", func(t *testing.T) {
		id := send(t, "DeviceName", "HostName")
		answer(t, id, accepted("DeviceName"), refused("HostName"))
		assertRefused(t, id, "host name")
		if reason := history(t, id).Failure.Reason; strings.Contains(reason, "device name") {
			t.Fatalf("reason names the item the device accepted: %q", reason)
		}
	})
	t.Run("accepted", func(t *testing.T) {
		id := send(t, "DeviceName")
		answer(t, id, accepted("DeviceName"))
		if row := history(t, id); row.State != "acknowledged" || row.Failure != nil {
			t.Fatalf("accepted item: %+v", row)
		}
		// A late refusal cannot undo the outcome the device already reported.
		answer(t, id, refused("DeviceName"))
		if row := history(t, id); row.State != "acknowledged" || row.Failure != nil {
			t.Fatalf("late refusal changed a settled command: %+v", row)
		}
	})
}

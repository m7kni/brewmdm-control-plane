package mdmcommandsuite

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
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
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/inventory"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/settings"
	"github.com/micromdm/plist"
)

func TestMDMSharedIPadSignOutRefreshesObservedRoster(t *testing.T) {
	t.Parallel()
	h := startLedgerSchemaHarness(t)
	pool, ctx := h.ApplicationPool(), t.Context()
	token, csrf := seedSettingsDeliveryOwner(t, h)
	signature, err := mdmboundary.NewSignatureVerifier(5 * time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	verifier := settingsDeliveryVerifier{signature, enrol.NewPostgresIdentityStore(pool)}
	checkIn := checkin.NewPostgresService(pool, nil)
	checkIn.RequireIssuedIdentity()
	limits, err := adminapi.LimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	reads, err := deviceread.NewService(pool, deviceread.ProfileIdentity{Identifier: "app.brewmdm.enrollment", UUID: uuid.NewString()}, limits.PageItems)
	if err != nil {
		t.Fatal(err)
	}
	sessions := auth.NewStore(pool)
	router, err := httpapi.NewRouter(httpapi.RouterConfig{
		ReleaseVersion: "test", Ready: mdmProfileOpenAPIReadiness{},
		MDM: &httpapi.MDMRoutesConfig{
			CheckIn: checkin.NewHandler(checkin.HandlerConfig{Verifier: verifier, Service: checkIn}),
			Connect: command.NewHandler(command.HandlerConfig{Verifier: verifier, Service: command.NewPostgresQueue(pool).WithRequireIssuedIdentity(true)}),
			SCEP:    http.NotFoundHandler(),
		},
		MDMSettingsCommands: &httpapi.MDMSettingsCommandsRoutesConfig{
			Sessions: sessions, Service: settings.NewService(pool, audit.NewPostgresAppender()), ExpectedOrigin: ownerEnrollmentTestOrigin,
		},
		MDMDevices: &httpapi.MDMDeviceRoutesConfig{
			Sessions: sessions, Service: reads, ExpectedOrigin: ownerEnrollmentTestOrigin, ResponseBytes: limits.ResponseBytes, Limits: limits,
		},
		MDMInventory: &httpapi.MDMInventoryRoutesConfig{
			Sessions: sessions, Service: inventory.NewService(pool), ExpectedOrigin: ownerEnrollmentTestOrigin,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(router)
	defer server.Close()
	const device, product, version, topic = "fixture-shared-ipad", "iPad14,1", "26.0", "com.apple.mgmt.test"
	const account = "fixture-student@school.example"
	// UserList and LogOutUser need no bit. Grant only the one for DeviceInformation.
	const allowQueryDeviceInformation = 16
	signer, _ := newSettingsDeliverySigner(t, h, server, allowQueryDeviceInformation, nil)
	settingsDeliveryPut(t, signer.DoCheckIn, map[string]any{
		"MessageType": "Authenticate", "UDID": device, "Topic": topic, "ProductName": product, "OSVersion": version,
	}, http.StatusOK, true)
	settingsDeliveryPut(t, signer.DoCheckIn, map[string]any{
		"MessageType": "TokenUpdate", "UDID": device, "Topic": topic, "PushMagic": "synthetic-magic", "Token": bytes.Repeat([]byte{0x27}, 32),
	}, http.StatusOK, true)
	readOffer := func(wire []byte, requestType string) string {
		t.Helper()
		var offer struct {
			CommandUUID string
			Command     struct{ RequestType string }
		}
		if err := plist.Unmarshal(wire, &offer); err != nil || offer.Command.RequestType != requestType || offer.CommandUUID == "" {
			t.Fatalf("offer = %+v, want %s with a UUID: %v", offer, requestType, err)
		}
		return offer.CommandUUID
	}
	idle := func(requestType string) string {
		t.Helper()
		return readOffer(settingsDeliveryConnect(t, signer, device, "Idle", "", http.StatusOK, false), requestType)
	}
	info := idle("DeviceInformation")
	settingsDeliveryPut(t, signer.DoReportResultsAndFetchNext, map[string]any{
		"UDID": device, "Status": "Acknowledged", "CommandUUID": info,
		"QueryResponses": map[string]any{"ProductName": product, "OSVersion": version, "IsSupervised": true, "IsMultiUser": true},
	}, http.StatusOK, true)
	var enrolment uuid.UUID
	if err := pool.QueryRow(ctx, `SELECT e.id FROM mdm_enrolments e JOIN mdm_devices d USING(device_channel_id)
		WHERE e.normalised_id=$1 AND e.user_channel_id IS NULL AND d.shared_ipad`, device).Scan(&enrolment); err != nil {
		t.Fatalf("signed inventory did not establish a Shared iPad: %v", err)
	}
	post := func(path, body string) string {
		t.Helper()
		r := remoteOperationRequest(token, csrf, body, uuid.NewString())
		r.URL.Path = path
		w := httptest.NewRecorder()
		router.ServeHTTP(w, r)
		var receipt struct {
			CommandUUID string `json:"commandUuid"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &receipt); w.Code != http.StatusAccepted || err != nil || receipt.CommandUUID == "" {
			t.Fatalf("POST %s: status=%d receipt=%+v err=%v", path, w.Code, receipt, err)
		}
		return receipt.CommandUUID
	}
	queueUserList := func() string {
		t.Helper()
		return post("/api/v1/mdm/inventory-queries", fmt.Sprintf(`{"enrolmentId":%q,"requestType":"UserList"}`, enrolment.String()))
	}
	offerSignOut := func() string {
		t.Helper()
		queued := post("/api/v1/mdm/enrolments/"+enrolment.String()+"/settings-commands", `{"command":"LogOutUser"}`)
		if offer := idle("LogOutUser"); offer != queued {
			t.Fatalf("LogOutUser offer %s did not match receipt %s", offer, queued)
		}
		return queued
	}
	reportUserList := func(id string, signedIn bool) {
		t.Helper()
		settingsDeliveryPut(t, signer.DoReportResultsAndFetchNext, map[string]any{
			"UDID": device, "Status": "Acknowledged", "CommandUUID": id,
			"Users": []any{map[string]any{"UserName": account, "IsLoggedIn": signedIn}},
		}, http.StatusOK, true)
	}
	assertRoster := func(source string, signedIn bool) time.Time {
		t.Helper()
		var sourceAt time.Time
		if err := pool.QueryRow(ctx, `SELECT r.received_at FROM mdm_command_results r JOIN mdm_commands c ON c.id=r.command_id
			WHERE r.enrolment_id=$1 AND c.command_uuid=$2`, enrolment, source).Scan(&sourceAt); err != nil {
			t.Fatal(err)
		}
		r := ownerLogRequestWithCredentials(http.MethodGet, "/api/v1/mdm/enrolments/"+enrolment.String(), nil, token, csrf)
		r.Header.Set("Sec-Fetch-Site", "same-origin")
		r.Header.Set("Sec-Fetch-Mode", "cors")
		w := httptest.NewRecorder()
		router.ServeHTTP(w, r)
		var detail deviceread.EnrolmentDetail
		if err := json.Unmarshal(w.Body.Bytes(), &detail); w.Code != http.StatusOK || err != nil {
			t.Fatalf("enrolment read: HTTP %d, decode %v", w.Code, err)
		}
		roster := detail.SharedIPadRoster
		if roster == nil || roster.ObservedAt == nil || !roster.ObservedAt.Equal(sourceAt) {
			t.Fatalf("enrolment roster did not keep the observation from UserList %s at %s: %+v", source, sourceAt, roster)
		}
		if len(roster.Users) != 1 || roster.Users[0].UserName != account || roster.Users[0].IsLoggedIn == nil || *roster.Users[0].IsLoggedIn != signedIn {
			t.Fatalf("enrolment roster did not show the fixture account with IsLoggedIn=%t: %+v", signedIn, roster.Users)
		}
		return *roster.ObservedAt
	}
	assertUserListCount := func(want int) {
		t.Helper()
		var count int
		err := pool.QueryRow(ctx, `SELECT count(*) FROM mdm_enrolment_queue q JOIN mdm_commands c ON c.id=q.command_id
			WHERE q.enrolment_id=$1 AND c.request_type='UserList'`, enrolment).Scan(&count)
		if err != nil || count != want {
			t.Fatalf("UserList queue rows = %d, want %d: %v", count, want, err)
		}
	}

	initial := queueUserList()
	if offer := idle("UserList"); offer != initial {
		t.Fatalf("initial UserList offer %s did not match receipt %s", offer, initial)
	}
	reportUserList(initial, true)
	before := assertRoster(initial, true)

	failed := offerSignOut()
	settingsDeliveryConnect(t, signer, device, "Error", failed, http.StatusOK, true)
	assertUserListCount(1)
	if observed := assertRoster(initial, true); !observed.Equal(before) {
		t.Fatal("failed sign-out changed the roster observation")
	}

	succeeded := offerSignOut()
	assertUserListCount(1) // The request and offer alone do not ask for a refresh.
	t.Log("first sign-out acknowledgement must return a new UserList")
	fresh := readOffer(settingsDeliveryConnect(t, signer, device, "Acknowledged", succeeded, http.StatusOK, false), "UserList")
	assertUserListCount(2)
	if observed := assertRoster(initial, true); !observed.Equal(before) {
		t.Fatal("sign-out acknowledgement changed the roster before a UserList report")
	}
	reportUserList(fresh, false)
	after := assertRoster(fresh, false)
	if !after.After(before) {
		t.Fatal("fresh UserList did not advance the roster observation")
	}
	settingsDeliveryConnect(t, signer, device, "Acknowledged", succeeded, http.StatusOK, true)
	assertUserListCount(2)
	if observed := assertRoster(fresh, false); !observed.Equal(after) {
		t.Fatal("repeated sign-out acknowledgement changed the roster observation")
	}

	// An existing queued read has not reached the iPad yet, so it covers sign-out.
	coalesced := offerSignOut()
	queued := queueUserList()
	if offer := readOffer(settingsDeliveryConnect(t, signer, device, "Acknowledged", coalesced, http.StatusOK, false), "UserList"); offer != queued {
		t.Fatalf("sign-out did not reuse queued UserList %s; offered %s", queued, offer)
	}
	assertUserListCount(3)
}

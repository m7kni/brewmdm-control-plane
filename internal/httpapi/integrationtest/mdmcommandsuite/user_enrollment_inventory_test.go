package mdmcommandsuite

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/deviceread"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/inventory"
	"github.com/micromdm/plist"
)

// Start at the persisted result of first TokenUpdate. The OIDC session is the
// operator's, not an employee authentication or an enrolment credential.
func TestUserEnrollmentInventoryThroughOwnerRouter(t *testing.T) {
	t.Parallel()
	_, token, csrf, h := productionMDMProfileRemovalRouter(t, "owner")
	pool := h.ApplicationPool()
	ctx := t.Context()
	var actor string
	if err := pool.QueryRow(ctx, `SELECT user_id FROM sessions`).Scan(&actor); err != nil {
		t.Fatal(err)
	}
	oidcSessions(t, h, actor, 0)
	reads, err := deviceread.NewService(pool, deviceread.ProfileIdentity{Identifier: "app.brewmdm.enrollment", UUID: uuid.NewString()}, 100)
	if err != nil {
		t.Fatal(err)
	}
	sessions := auth.NewStore(pool)
	router := oidcRouter(t, httpapi.RouterConfig{
		MDMDevices:   &httpapi.MDMDeviceRoutesConfig{Sessions: sessions, Service: reads.WithEnrolmentRuntime(true, false), ExpectedOrigin: ownerEnrollmentTestOrigin, ResponseBytes: 1 << 20},
		MDMInventory: &httpapi.MDMInventoryRoutesConfig{Sessions: sessions, Service: inventory.NewService(pool), ExpectedOrigin: ownerEnrollmentTestOrigin},
	})
	for _, tc := range []struct{ family, platform, os, kind string }{
		{"Mac", "macos", "macOS", "fixed-user-enrollment"},
		{"iPhone", "ios", "iOS", "fixed-user-enrollment"},
		{"iPad", "ios", "iOS", "fixed-user-enrollment"},
		{"Mac", "macos", "macOS", "declared-mask"},
	} {
		t.Run(tc.family+"/"+tc.kind, func(t *testing.T) {
			id, channel := uuid.NewString(), uuid.NewString()
			oidcExec(t, h, `INSERT INTO mdm_devices(device_channel_id,platform,model_family,operating_system,os_version) VALUES($1,$2,$3,$4,'27.0')`, channel, tc.platform, tc.family, tc.os)
			oidcExec(t, h, `INSERT INTO mdm_channel_identity_namespaces(device_channel_id,namespace) VALUES($1,'user-enrollment')`, channel)
			oidcExec(t, h, `INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,supervised,topic,push_magic,token_hex,token_update_tally) VALUES($1,$2,$2,'user-enrollment-device',true,false,'topic','magic','aa',1)`, id, channel)
			oidcExec(t, h, `INSERT INTO mdm_issued_access_rights(enrolment_id,rights_kind,rights_mask) VALUES($1,$2,0)`, id, tc.kind)
			request := ownerLogRequestWithCredentials(http.MethodGet, "/api/v1/mdm/enrolments/"+id, nil, token, csrf)
			request.Header.Set("Sec-Fetch-Site", "same-origin")
			request.Header.Set("Sec-Fetch-Mode", "cors")
			response := httptest.NewRecorder()
			router.ServeHTTP(response, request)
			var detail deviceread.EnrolmentDetail
			if err := json.Unmarshal(response.Body.Bytes(), &detail); err != nil || response.Code != http.StatusOK || !detail.PersonallyOwned || detail.Enrolment.Correlation != "not-applicable" {
				t.Fatalf("personal enrolment detail: HTTP %d, err %v", response.Code, err)
			}
			fixed := tc.kind == "fixed-user-enrollment"
			if !slices.ContainsFunc(detail.Actions, func(a deviceread.EnrolmentAction) bool { return a.Action == "inventory" && a.Available == fixed }) {
				t.Fatalf("inventory action does not match issued kind: %+v", detail.Actions)
			}
			post := func(query string, want int) {
				t.Helper()
				body := bytes.NewBufferString(`{"enrolmentId":"` + id + `","requestType":"` + query + `"}`)
				r := ownerLogRequestWithCredentials(http.MethodPost, "/api/v1/mdm/inventory-queries", body, token, csrf)
				r.Header.Set("Content-Type", "application/json")
				r.Header.Set("Origin", ownerEnrollmentTestOrigin)
				r.Header.Set("Sec-Fetch-Site", "same-origin")
				r.Header.Set("Sec-Fetch-Mode", "cors")
				w := httptest.NewRecorder()
				router.ServeHTTP(w, r)
				if w.Code != want {
					t.Fatalf("%s: HTTP %d, want %d", query, w.Code, want)
				}
			}
			post("UserList", http.StatusBadRequest)
			want := []string{}
			if fixed {
				want = []string{"DeviceInformation", "SecurityInfo"}
				post("SecurityInfo", http.StatusAccepted)
				post("RefreshInventory", http.StatusAccepted)
			} else {
				post("SecurityInfo", http.StatusForbidden)
				post("RefreshInventory", http.StatusForbidden)
			}
			var queued []string
			if err := pool.QueryRow(ctx, `SELECT ARRAY(SELECT c.request_type FROM mdm_enrolment_queue q JOIN mdm_commands c ON c.id=q.command_id WHERE q.enrolment_id=$1 ORDER BY c.request_type)`, id).Scan(&queued); err != nil || !slices.Equal(queued, want) {
				t.Fatalf("queued %v, want %v: %v", queued, want, err)
			}
			if !fixed {
				return
			}
			for _, query := range want {
				if _, ok := detail.InventoryAnswers[query]; !ok || len(detail.InventoryAnswers) != len(want) {
					t.Fatalf("eligible reads: %v, want %v", detail.InventoryAnswers, want)
				}
			}
			var raw []byte
			if err := pool.QueryRow(ctx, `SELECT c.raw_payload FROM mdm_enrolment_queue q JOIN mdm_commands c ON c.id=q.command_id WHERE q.enrolment_id=$1 AND c.request_type='DeviceInformation'`, id).Scan(&raw); err != nil {
				t.Fatal(err)
			}
			var wire struct{ Command struct{ Queries []string } }
			if err := plist.Unmarshal(raw, &wire); err != nil || !slices.Contains(wire.Command.Queries, "OSVersion") {
				t.Fatalf("missing OS version query: %v, %v", wire.Command.Queries, err)
			}
			for _, forbidden := range []string{"UDID", "SerialNumber", "IMEI", "ServiceSubscriptions", "WiFiMAC"} {
				if slices.Contains(wire.Command.Queries, forbidden) {
					t.Errorf("requested %s", forbidden)
				}
			}
		})
	}
}

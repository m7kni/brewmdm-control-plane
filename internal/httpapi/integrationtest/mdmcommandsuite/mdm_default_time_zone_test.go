package mdmcommandsuite

import (
	"bytes"
	"encoding/json"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/commandorigin"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/checkin"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/deviceread"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/enrol"
	"github.com/micromdm/plist"
)

// The device record follows what the phone answered for the default time zone
// itself, and a phone that must not get one is sent nothing (#4536).
func TestMDMDefaultTimeZoneReachesTheDeviceRecord(t *testing.T) {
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
	queue := command.NewPostgresQueue(pool).WithRequireIssuedIdentity(true)
	router, err := httpapi.NewRouter(httpapi.RouterConfig{
		ReleaseVersion: "test", Ready: mdmProfileOpenAPIReadiness{},
		MDM: &httpapi.MDMRoutesConfig{
			CheckIn: checkin.NewHandler(checkin.HandlerConfig{Verifier: verifier, Service: checkIn}),
			Connect: command.NewHandler(command.HandlerConfig{Verifier: verifier, Service: queue}),
			SCEP:    http.NotFoundHandler(),
		},
		MDMDevices: &httpapi.MDMDeviceRoutesConfig{Sessions: auth.NewStore(pool), Service: reads, ExpectedOrigin: ownerEnrollmentTestOrigin, Limits: limits, ResponseBytes: limits.ResponseBytes},
	})
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(router)
	defer server.Close()
	exec := func(t *testing.T, sql string, args ...any) {
		t.Helper()
		if _, err := h.MigrationPool().Exec(t.Context(), sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	choose := func(t *testing.T, zone string) {
		t.Helper()
		exec(t, `INSERT INTO runtime_settings(key,value,revision,updated_by_user_id,updated_by_session_id,updated_at)
 SELECT 'mdm.ade.defaultTimeZone',to_jsonb($1::text),1,id,gen_random_uuid(),clock_timestamp() FROM users LIMIT 1
 ON CONFLICT(key) DO UPDATE SET value=EXCLUDED.value,revision=runtime_settings.revision+1`, zone)
	}

	type sent struct {
		CommandUUID string
		Command     struct {
			RequestType string
			Settings    []struct{ Item, TimeZone string }
		}
	}
	lineages := map[string][]byte{}
	// enrol checks the phone in and answers its first inventory request. It
	// returns what the server sends next, empty when nothing.
	enrol := func(t *testing.T, device string, ade, supervised bool) (func(map[string]any) sent, sent) {
		t.Helper()
		phone, lineage := newSettingsDeliverySigner(t, h, server, 8191, lineages[device])
		lineages[device] = lineage
		settingsDeliveryCheckin(t, phone, device)
		exec(t, `UPDATE mdm_enrolments SET ade=$2 WHERE normalised_id=$1`, device, ade)
		put := func(fields map[string]any) sent {
			t.Helper()
			fields["UDID"] = device
			raw, err := plist.Marshal(fields)
			if err != nil {
				t.Fatal(err)
			}
			response, err := phone.DoReportResultsAndFetchNext(t.Context(), bytes.NewReader(raw))
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = response.Body.Close() }()
			body, err := io.ReadAll(response.Body)
			if err != nil || response.StatusCode != http.StatusOK {
				t.Fatalf("report %v: status=%d err=%v", fields["Status"], response.StatusCode, err)
			}
			var next sent
			if len(body) > 0 {
				if err := plist.Unmarshal(body, &next); err != nil {
					t.Fatal(err)
				}
			}
			return next
		}
		inventory := put(map[string]any{"Status": "Idle"})
		if inventory.Command.RequestType != "DeviceInformation" {
			t.Fatalf("first command = %+v, want DeviceInformation", inventory)
		}
		return put, put(map[string]any{"Status": "Acknowledged", "CommandUUID": inventory.CommandUUID, "QueryResponses": map[string]any{"IsSupervised": supervised}})
	}
	record := func(t *testing.T, device string) *deviceread.TimeZoneAtEnrolment {
		t.Helper()
		var id uuid.UUID
		if err := pool.QueryRow(t.Context(), `SELECT id FROM mdm_enrolments WHERE normalised_id=$1`, device).Scan(&id); err != nil {
			t.Fatal(err)
		}
		request := ownerLogRequestWithCredentials(http.MethodGet, "/api/v1/mdm/enrolments/"+id.String(), nil, token, csrf)
		request.Header.Set("Sec-Fetch-Site", "same-origin")
		request.Header.Set("Sec-Fetch-Mode", "cors")
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		var detail struct {
			TimeZoneAtEnrolment *deviceread.TimeZoneAtEnrolment
		}
		if err := json.Unmarshal(response.Body.Bytes(), &detail); response.Code != http.StatusOK || err != nil {
			t.Fatalf("device record = %d %s, err=%v", response.Code, response.Body, err)
		}
		return detail.TimeZoneAtEnrolment
	}
	requireState := func(t *testing.T, device, state string) *deviceread.TimeZoneAtEnrolment {
		t.Helper()
		got := record(t, device)
		if got == nil || got.TimeZone != "Europe/London" || got.State != state || (got.Reason != nil) != (state == "refused") {
			t.Fatalf("time zone at enrolment = %+v, want %s", got, state)
		}
		return got
	}
	requireZone := func(t *testing.T, next sent) string {
		t.Helper()
		if len(next.Command.Settings) != 1 || next.Command.Settings[0].Item != "TimeZone" || next.Command.Settings[0].TimeZone != "Europe/London" {
			t.Fatalf("command after the first inventory = %+v, want the default time zone", next)
		}
		return next.CommandUUID
	}
	requireNothing := func(t *testing.T, device string, next sent) {
		t.Helper()
		if next.CommandUUID != "" {
			t.Fatalf("sent %+v, want nothing", next)
		}
		if got := record(t, device); got != nil {
			t.Fatalf("record shows %+v, want nothing", got)
		}
	}
	information := func(t *testing.T, device string) string {
		t.Helper()
		var id uuid.UUID
		if err := pool.QueryRow(t.Context(), `SELECT id FROM mdm_enrolments WHERE normalised_id=$1`, device).Scan(&id); err != nil {
			t.Fatal(err)
		}
		uid := uuid.NewString()
		raw, err := plist.Marshal(map[string]any{"CommandUUID": uid, "Command": map[string]any{"RequestType": "DeviceInformation", "Queries": []string{"IsSupervised"}}})
		if err != nil {
			t.Fatal(err)
		}
		if err := queue.Enqueue(t.Context(), commandorigin.Automatic("fixture"), command.QueueCommand{EnrolmentID: id, UUID: uid, RequestType: "DeviceInformation", Raw: raw, ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
			t.Fatal(err)
		}
		return uid
	}

	t.Run("nothing chosen, then chosen later", func(t *testing.T) {
		const device = "zone-unset"
		put, next := enrol(t, device, true, true)
		requireNothing(t, device, next)
		choose(t, "Europe/London")
		id := information(t, device)
		if offered := put(map[string]any{"Status": "Idle"}); offered.CommandUUID != id {
			t.Fatalf("offered %+v, want the inventory request", offered)
		}
		requireNothing(t, device, put(map[string]any{"Status": "Acknowledged", "CommandUUID": id, "QueryResponses": map[string]any{"IsSupervised": true}}))
	})
	choose(t, "Europe/London")
	t.Run("not supervised", func(t *testing.T) {
		_, next := enrol(t, "zone-unsupervised", true, false)
		requireNothing(t, "zone-unsupervised", next)
	})
	t.Run("not automated", func(t *testing.T) {
		_, next := enrol(t, "zone-manual", false, true)
		requireNothing(t, "zone-manual", next)
	})
	const device = "zone-phone"
	t.Run("refused", func(t *testing.T) {
		put, next := enrol(t, device, true, true)
		id := requireZone(t, next)
		requireState(t, device, "pending")
		if again := put(map[string]any{"Status": "Acknowledged", "CommandUUID": id, "Settings": []map[string]any{{"Item": "TimeZone", "Status": "Error", "ErrorChain": []map[string]any{{"ErrorCode": 28003, "ErrorDomain": "DMCSettingsErrorDomain"}}}}}); again.CommandUUID != "" {
			t.Fatalf("a refusal was followed by %+v", again)
		}
		if reason := *requireState(t, device, "refused").Reason; !strings.Contains(reason, "force automatic date and time") {
			t.Fatalf("reason %q does not name the restriction", reason)
		}
	})
	t.Run("enrolled again and accepted", func(t *testing.T) {
		put, next := enrol(t, device, true, true)
		id := requireZone(t, next)
		requireState(t, device, "pending")
		put(map[string]any{"Status": "Acknowledged", "CommandUUID": id, "Settings": []map[string]any{{"Item": "TimeZone", "Status": "Acknowledged"}}})
		requireState(t, device, "accepted")
	})
	t.Run("answered without the item", func(t *testing.T) {
		put, next := enrol(t, device, true, true)
		put(map[string]any{"Status": "Acknowledged", "CommandUUID": requireZone(t, next)})
		requireState(t, device, "unknown")
	})
}

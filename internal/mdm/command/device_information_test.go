//go:build !no_testdb

package command

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/commandorigin"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	"github.com/google/uuid"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/micromdm/plist"
)

func TestIOSDeviceInformationTypedFactsThroughAuthenticatedQueue(t *testing.T) {
	t.Parallel()
	for _, rights := range []int64{8191, 16} {
		t.Run(fmt.Sprint(rights), func(t *testing.T) { testIOSDeviceFacts(t, rights) })
	}
}

func testIOSDeviceFacts(t *testing.T, rights int64) {
	h := startCommandSchema(t)
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	id := seedQueueEnrolment(ctx, t, h, "fixture-ios")
	if _, err := h.ApplicationPool().Exec(ctx, `UPDATE mdm_devices SET platform='ios',model_family='iPhone',operating_system='iOS',os_version='26.0' WHERE device_channel_id='fixture-ios'`); err != nil {
		t.Fatal(err)
	}
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES($1,$2)`, id, rights); err != nil {
		t.Fatal(err)
	}
	queue := NewPostgresQueue(h.ApplicationPool())
	commands := []string{uuid.NewString(), uuid.NewString(), uuid.NewString()}
	for _, commandID := range commands {
		raw, err := plist.Marshal(map[string]any{"CommandUUID": commandID, "Command": map[string]any{"RequestType": "DeviceInformation", "Queries": []string{"ServiceSubscriptions", "IsNetworkTethered"}}})
		if err != nil {
			t.Fatal(err)
		}
		if err := queue.Enqueue(ctx, commandorigin.Automatic("fixture"), QueueCommand{EnrolmentID: id, UUID: commandID, RequestType: "DeviceInformation", Raw: raw, ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
			t.Fatal(err)
		}
	}
	verifier, err := mdmboundary.NewSignatureVerifier(5 * time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(NewHandler(HandlerConfig{Verifier: verifier, Service: queue}))
	defer server.Close()
	transport, certificate := commandSimulatorTransportWithIdentity(t, server)
	seedCertificateAssociation(ctx, t, h, "fixture-ios", certificate)
	send := func(raw []byte) []byte {
		t.Helper()
		response, err := transport.DoReportResultsAndFetchNext(ctx, bytes.NewReader(raw))
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = response.Body.Close() }()
		body, err := io.ReadAll(response.Body)
		if err != nil {
			t.Fatal(err)
		}
		if response.StatusCode != http.StatusOK {
			t.Fatalf("HTTP status=%d", response.StatusCode)
		}
		return body
	}
	idle, _ := plist.Marshal(map[string]any{"UDID": "fixture-ios", "Status": "Idle"})
	var wire struct{ CommandUUID string }
	if err := plist.Unmarshal(send(idle), &wire); err != nil || wire.CommandUUID != commands[0] {
		t.Fatalf("initial command=%+v err=%v", wire, err)
	}
	fixture, err := os.ReadFile("../inventory/testdata/ios-device-information.plist")
	if err != nil {
		t.Fatal(err)
	}
	reply := send(bytes.ReplaceAll(fixture, []byte("FIXTURE-COMMAND"), []byte(commands[0])))
	if err := plist.Unmarshal(reply, &wire); err != nil || wire.CommandUUID != commands[1] {
		t.Fatalf("next command=%+v err=%v", wire, err)
	}
	if rights == 16 {
		var count int
		if err := h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_inventory_facts WHERE enrolment_id=$1 AND path IN ('DeviceInformation/QueryResponses/ServiceSubscriptions','DeviceInformation/QueryResponses/IsNetworkTethered','DeviceInformation/QueryResponses/DataRoamingEnabled','DeviceInformation/QueryResponses/PersonalHotspotEnabled')`, id).Scan(&count); err != nil || count != 0 {
			t.Fatalf("unsolicited network facts bypassed issued rights: count=%d err=%v", count, err)
		}
		return
	}
	var value []byte
	var sourceCommand string
	var observedAt time.Time
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT f.value,c.command_uuid,f.observed_at FROM mdm_inventory_facts f JOIN mdm_commands c ON c.id=f.command_id JOIN mdm_command_results r ON r.command_id=f.command_id AND r.enrolment_id=f.enrolment_id WHERE f.enrolment_id=$1 AND f.path='DeviceInformation/QueryResponses/ServiceSubscriptions' AND r.status='Acknowledged' AND r.received_at=f.observed_at`, id).Scan(&value, &sourceCommand, &observedAt); err != nil {
		t.Fatalf("typed subscriptions did not reach acknowledged inventory: %v", err)
	}
	var v struct {
		State string           `json:"state"`
		Items []map[string]any `json:"items"`
	}
	if json.Unmarshal(value, &v) != nil || v.State != "reported" || len(v.Items) != 2 || v.Items[0]["IsVoicePreferred"] != false || sourceCommand != commands[0] || observedAt.IsZero() {
		t.Fatalf("invalid typed custody/provenance: %s %s %v", value, sourceCommand, observedAt)
	}
	if bytes.Contains(value, []byte("must-not-project")) {
		t.Fatal("unknown subscription field reached durable inventory")
	}
	var boolValue []byte
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT value FROM mdm_inventory_facts WHERE enrolment_id=$1 AND path='DeviceInformation/QueryResponses/IsNetworkTethered'`, id).Scan(&boolValue); err != nil || string(boolValue) != "false" {
		t.Fatalf("false network fact missing: %s %v", boolValue, err)
	}
	invalid, err := plist.Marshal(map[string]any{"UDID": "fixture-ios", "Status": "Acknowledged", "CommandUUID": commands[1], "QueryResponses": map[string]any{"ServiceSubscriptions": []any{map[string]any{"IsRoaming": "not-bool"}}}})
	if err != nil {
		t.Fatal(err)
	}
	if err := plist.Unmarshal(send(invalid), &wire); err != nil || wire.CommandUUID != commands[2] {
		t.Fatalf("invalid inventory stalled queue: %+v %v", wire, err)
	}
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT value FROM mdm_inventory_facts WHERE enrolment_id=$1 AND path='DeviceInformation/QueryResponses/ServiceSubscriptions'`, id).Scan(&value); err != nil {
		t.Fatal(err)
	}
	var withdrawn struct {
		State string `json:"state"`
		Items any    `json:"items"`
	}
	if json.Unmarshal(value, &withdrawn) != nil || withdrawn.State != "invalid" || withdrawn.Items != nil {
		t.Fatalf("invalid response left prior usable subscription: %s", value)
	}
	// Replayed acknowledgement cannot resurrect superseded subscription facts.
	send(bytes.ReplaceAll(fixture, []byte("FIXTURE-COMMAND"), []byte(commands[0])))
	var replay []byte
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT value FROM mdm_inventory_facts WHERE enrolment_id=$1 AND path='DeviceInformation/QueryResponses/ServiceSubscriptions'`, id).Scan(&replay); err != nil || !bytes.Equal(replay, value) {
		t.Fatalf("replay changed projection: %s %v", replay, err)
	}
}

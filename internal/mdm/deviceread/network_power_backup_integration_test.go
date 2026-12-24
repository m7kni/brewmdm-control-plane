package deviceread

import (
	"encoding/json"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/commandorigin"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	mdmschema "github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"github.com/micromdm/plist"
)

func TestNetworkPowerBackupInventoryFromAcknowledgedDeviceReply(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	h := startDeviceReadHarness(t)
	actor, session := seedDeviceReadSession(ctx, t, h)
	permitted := seedIOSPhone(ctx, t, h, "synthetic-inventory-permitted", true)
	noNetwork := seedIOSPhone(ctx, t, h, "synthetic-inventory-no-network", true)
	mask := mdmschema.AppleAccessRightBits["AllowQueryDeviceInformation"]
	network := mdmschema.AppleAccessRightBits["AllowQueryNetworkInformation"]
	backup := time.Date(2026, 2, 2, 3, 4, 5, 0, time.UTC)
	service, err := NewService(h.ApplicationPool(), ProfileIdentity{Identifier: "app.brewmdm.enrollment", UUID: uuid.NewString()}, 100)
	if err != nil {
		t.Fatal(err)
	}
	browser := auth.Session{ID: session.String(), UserID: actor.String(), Scope: authz.GeneralSession}
	queue := command.NewPostgresQueue(h.ApplicationPool())
	mac := "02:00:00:00:00:0b"
	for _, tc := range []struct {
		device  iosPhone
		rights  int64
		network bool
	}{
		{permitted, mask | network, true}, {noNetwork, mask, false},
	} {
		if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_issued_access_rights(enrolment_id, rights_mask) VALUES($1,$2)`, tc.device.enrolment, tc.rights); err != nil {
			t.Fatal(err)
		}
		id := uuid.NewString()
		raw, err := plist.Marshal(map[string]any{"CommandUUID": id, "Command": map[string]any{"RequestType": "DeviceInformation", "Queries": []string{"DeviceName", "ModelName", "OSVersion", "BatteryLevel", "IsCloudBackupEnabled", "LastCloudBackupDate"}}})
		if err != nil {
			t.Fatal(err)
		}
		if err := queue.Enqueue(ctx, commandorigin.Automatic("fixture"), command.QueueCommand{EnrolmentID: tc.device.enrolment, UUID: id, RequestType: "DeviceInformation", Raw: raw, ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
			t.Fatal(err)
		}
		reply, err := queue.ReportAndNext(ctx, tc.device.enrolment, command.Result{Status: "Idle"})
		if err != nil || reply.Command == nil || reply.Command.UUID != id {
			t.Fatalf("delivery = %+v, %v", reply, err)
		}
		raw, err = plist.Marshal(map[string]any{"CommandUUID": id, "UDID": tc.device.channel, "Status": "Acknowledged", "QueryResponses": map[string]any{
			"DeviceName": "Reception phone", "ModelName": "Phone model", "OSVersion": "27.0", "WiFiMAC": mac, "BatteryLevel": 0.0, "IsCloudBackupEnabled": false, "LastCloudBackupDate": backup,
		}})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := queue.ReportAndNext(ctx, tc.device.enrolment, command.Result{CommandUUID: id, Status: "Acknowledged", Raw: raw}); err != nil {
			t.Fatal(err)
		}
		detail, err := service.Enrolment(ctx, browser, tc.device.enrolment.String())
		if err != nil {
			t.Fatal(err)
		}
		if e := detail.Enrolment; e.DeviceName == nil || *e.DeviceName != "Reception phone" || e.LogicalName == nil || *e.LogicalName == nil || **e.LogicalName != "Reception phone" || e.ModelName == nil || *e.ModelName != "Phone model" {
			t.Fatalf("observed identity: %+v", e)
		}
		items := map[string]EnrolmentInventoryItem{}
		for _, item := range detail.Inventory.Items {
			items[item.Name] = item
		}
		for key, want := range map[string]string{"BatteryLevel": "0", "IsCloudBackupEnabled": "false", "LastCloudBackupDate": `"2026-02-02T03:04:05Z"`} {
			item := items[key]
			if string(item.Value) != want || item.ObservedAt == nil || item.ObservedAt.Equal(backup) {
				t.Errorf("%s = %+v, want %s with a separate observation time", key, item, want)
			}
		}
		if _, reported := items["WiFiMAC"]; reported != tc.network {
			t.Errorf("Wi-Fi read = %v, want %v for issued rights", reported, tc.network)
		}
		var stored bool
		if err := h.ApplicationPool().QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_inventory_facts WHERE enrolment_id=$1 AND path='DeviceInformation/QueryResponses/WiFiMAC')`, tc.device.enrolment).Scan(&stored); err != nil || stored != tc.network {
			t.Errorf("Wi-Fi persisted = %v, %v, want %v", stored, err, tc.network)
		}
	}
	limits, err := adminapi.LimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.ApplicationPool().Exec(ctx, `UPDATE device_logical_names SET logical_name='Visitor desk', updated_by_user_id=$2 WHERE enrolment_id=$1`, permitted.enrolment, actor); err != nil {
		t.Fatal(err)
	}
	matched, err := service.SearchEnrolments(ctx, browser, "", EnrolmentListActive, "VISITOR", limits)
	if err != nil || len(matched.Enrolments) != 1 || matched.Enrolments[0].EnrolmentID != permitted.enrolment.String() || matched.Enrolments[0].DeviceName == nil || *matched.Enrolments[0].DeviceName != "Reception phone" {
		t.Fatalf("logical search replaced observed identity: %+v %v", matched, err)
	}
	page, err := service.Enrolments(ctx, browser, "", EnrolmentListActive, limits)
	if err != nil {
		t.Fatal(err)
	}
	if len(page.Enrolments) != 2 {
		t.Fatalf("list = %+v", page)
	}
	for _, item := range page.Enrolments {
		raw, err := json.Marshal(item)
		if err != nil {
			t.Fatal(err)
		}
		var wire struct {
			InventorySearch []string `json:"inventorySearch"`
		}
		if err := json.Unmarshal(raw, &wire); err != nil {
			t.Fatal(err)
		}
		match := slices.Contains(wire.InventorySearch, mac)
		if match != (item.EnrolmentID == permitted.enrolment.String()) || !slices.Contains(wire.InventorySearch, "0%") || !slices.Contains(wire.InventorySearch, "iCloud backup disabled") {
			t.Errorf("wrong inventory search terms: %s", raw)
		}
	}
}

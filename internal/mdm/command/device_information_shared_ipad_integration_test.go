package command

import (
	"context"
	"testing"

	"github.com/google/uuid"
	"github.com/micromdm/plist"
)

// Constructed from the pinned Apple DeviceInformation schema (IsMultiUser),
// not a device recording.
func TestDeviceInformationRecordsSharedIPadModeForAnIPadOnly(t *testing.T) {
	t.Parallel()
	harness := startCommandSchema(t)
	ctx := context.Background()
	queue := NewPostgresQueue(harness.ApplicationPool())
	report := func(t *testing.T, enrolment uuid.UUID, deviceID, product string, multiUser any) {
		t.Helper()
		commandID := enqueueInformationCommand(t, queue, enrolment, "DeviceInformation")
		responses := map[string]any{"UDID": deviceID, "ProductName": product, "OSVersion": "26.1"}
		if multiUser != nil {
			responses["IsMultiUser"] = multiUser
		}
		raw, err := plist.Marshal(map[string]any{"CommandUUID": commandID, "UDID": deviceID, "Status": "Acknowledged", "QueryResponses": responses})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := queue.ReportAndNext(ctx, enrolment, Result{CommandUUID: commandID, Status: "Acknowledged", Raw: raw}); err != nil {
			t.Fatal(err)
		}
	}
	shared := func(t *testing.T, deviceID string) bool {
		t.Helper()
		var value bool
		if err := harness.ApplicationPool().QueryRow(ctx, `SELECT shared_ipad FROM mdm_devices WHERE device_channel_id=$1`, deviceID).Scan(&value); err != nil {
			t.Fatal(err)
		}
		return value
	}
	for _, tc := range []struct {
		name, product string
		reports       []any
		want          bool
	}{
		{name: "ipad-multi-user", product: "iPad14,1", reports: []any{true}, want: true},
		{name: "ipad-single-user", product: "iPad14,1", reports: []any{false}, want: false},
		{name: "ipad-leaves-shared-mode", product: "iPad14,1", reports: []any{true, false}, want: false},
		{name: "ipad-omitted-keeps-mode", product: "iPad14,1", reports: []any{true, nil}, want: true},
		{name: "ipad-non-boolean-ignored", product: "iPad14,1", reports: []any{true, "false"}, want: true},
		{name: "iphone-never-shared", product: "iPhone16,2", reports: []any{true}, want: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			enrolment := seedQueueEnrolment(ctx, t, harness, tc.name)
			for _, reported := range tc.reports {
				report(t, enrolment, tc.name, tc.product, reported)
			}
			if got := shared(t, tc.name); got != tc.want {
				t.Fatalf("shared_ipad = %v, want %v", got, tc.want)
			}
		})
	}
	// Shared iPad mode belongs to one authentication generation: a new
	// Authenticate clears it until the next DeviceInformation answer.
	if _, err := harness.MigrationPool().Exec(ctx, `UPDATE mdm_devices SET authentication_generation=gen_random_uuid() WHERE device_channel_id='ipad-multi-user'`); err != nil {
		t.Fatal(err)
	}
	if shared(t, "ipad-multi-user") {
		t.Fatal("a new authentication generation kept Shared iPad mode")
	}
	// The application role still cannot write the column directly.
	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE mdm_devices SET shared_ipad=true WHERE device_channel_id='ipad-multi-user'`); err == nil {
		t.Fatal("application role wrote shared_ipad directly")
	}
}

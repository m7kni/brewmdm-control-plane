//go:build !no_testdb

package command

import (
	"testing"

	"github.com/google/uuid"
	"github.com/micromdm/plist"
)

func TestADEDeviceNameReconcilesObservedDrift(t *testing.T) {
	t.Parallel()
	h := startCommandSchema(t)
	ctx := t.Context()
	const channel = "naming-fixture"
	id := seedQueueEnrolment(ctx, t, h, channel)
	owner := uuid.New()
	for _, setup := range []struct {
		query string
		args  []any
	}{
		{`WITH person AS (INSERT INTO users(id,state) VALUES($1,'active') RETURNING id)
 INSERT INTO access_assignments(user_id,role,limited) SELECT id,'owner',false FROM person`, []any{owner}},
		{`INSERT INTO runtime_settings (key,value,revision,updated_by_user_id,updated_by_session_id,updated_at) VALUES ('mdm.ade.deviceNameTemplate',to_jsonb($1::text),1,$2,$3,clock_timestamp())`, []any{"Lab-{{SERIAL}}", owner, uuid.New()}},
		{`UPDATE mdm_devices SET serial_number='TESTSERIAL' WHERE device_channel_id=$1`, []any{channel}},
		{`UPDATE mdm_enrolments SET ade=true WHERE id=$1`, []any{id}},
		{`INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES($1,8191)`, []any{id}},
	} {
		if _, err := h.MigrationPool().Exec(ctx, setup.query, setup.args...); err != nil {
			t.Fatal(err)
		}
	}

	queue := NewPostgresQueue(h.ApplicationPool())
	observe := func(name, host string) Reply {
		t.Helper()
		commandID := enqueueInformationCommand(t, queue, id, "DeviceInformation")
		payload, err := plist.Marshal(map[string]any{"CommandUUID": commandID, "UDID": channel, "Status": "Acknowledged", "QueryResponses": map[string]any{
			"DeviceName": name, "HostName": host, "ProductName": "VirtualMac2,1", "OSVersion": "26.0",
		}})
		if err != nil {
			t.Fatal(err)
		}
		reply, err := queue.ReportAndNext(ctx, id, Result{CommandUUID: commandID, Status: "Acknowledged", Raw: payload})
		if err != nil {
			t.Fatal(err)
		}
		return reply
	}
	for _, tc := range []struct {
		name, host         string
		wantName, wantHost bool
	}{
		{"Factory name", "factory", true, true},
		{"Lab-TESTSERIAL", "lab-testserial", false, false},
		{"Changed again", "lab-testserial", true, false},
		{"Lab-TESTSERIAL", "changed-host", false, true},
	} {
		reply := observe(tc.name, tc.host)
		if !tc.wantName && !tc.wantHost {
			if reply.Command != nil {
				t.Fatal("an inventory match queued another command")
			}
			continue
		}
		if reply.Command == nil || reply.Command.RequestType != "Settings" {
			t.Fatal("observed ADE name drift did not queue a Settings command")
		}
		var payload struct {
			Command struct {
				Settings []struct{ Item, DeviceName, HostName string }
			}
		}
		if err := plist.Unmarshal(reply.Command.Raw, &payload); err != nil {
			t.Fatal(err)
		}
		items := payload.Command.Settings
		seenName, seenHost := false, false
		for _, item := range items {
			switch {
			case item.Item == "DeviceName" && item.DeviceName == "Lab-TESTSERIAL" && item.HostName == "" && !seenName:
				seenName = true
			case item.Item == "HostName" && item.HostName == "Lab-TESTSERIAL" && item.DeviceName == "" && !seenHost:
				seenHost = true
			default:
				t.Fatalf("unexpected device naming item: %+v", item)
			}
		}
		if seenName != tc.wantName || seenHost != tc.wantHost {
			t.Fatalf("unexpected device naming payload: %+v", items)
		}
		if _, err := queue.ReportAndNext(ctx, id, Result{Status: "Acknowledged", CommandUUID: reply.Command.UUID}); err != nil {
			t.Fatal(err)
		}
	}
	var logical string
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT logical_name FROM device_logical_names WHERE enrolment_id=$1`, id).Scan(&logical); err != nil || logical != "Lab-TESTSERIAL" {
		t.Fatalf("ADE initial name %q: %v", logical, err)
	}
	if _, err := h.MigrationPool().Exec(ctx, `UPDATE mdm_issued_access_rights SET rights_mask=8191-2048 WHERE enrolment_id=$1`, id); err != nil {
		t.Fatal(err)
	}
	if got := observe("No issued right", "changed-host"); got.Command != nil {
		t.Fatal("managed naming bypassed AllowSettings")
	}
	if _, err := h.MigrationPool().Exec(ctx, `UPDATE mdm_issued_access_rights SET rights_mask=8191 WHERE enrolment_id=$1`, id); err != nil {
		t.Fatal(err)
	}
	if _, err := h.ApplicationPool().Exec(ctx, `UPDATE device_logical_names SET logical_name=NULL,updated_by_user_id=$2 WHERE enrolment_id=$1`, id, owner); err != nil {
		t.Fatal(err)
	}
	if got := observe("User changed name", "user-changed"); got.Command != nil {
		t.Fatal("manual clear was undone by ADE")
	}
	var cleared bool
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT logical_name IS NULL FROM device_logical_names WHERE enrolment_id=$1`, id).Scan(&cleared); err != nil || !cleared {
		t.Fatalf("observation overwrote clear: %v", err)
	}
}

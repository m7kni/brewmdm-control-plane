package main

import (
	"bytes"
	"io"
	"net/http"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/micromdm/nanomdm/test/protocol"
	"github.com/micromdm/plist"
)

// Exercise first activation through the same mounted production handler and
// issued signers as the ordinary enrolment and command loop.
func testRuntimeAutomaticDDM(t *testing.T, pool *pgxpool.Pool, transport *protocol.Transport, issueSigner func()) {
	t.Helper()
	ctx := t.Context()
	send := func(message map[string]any, checkIn bool) []byte {
		t.Helper()
		body, err := plist.Marshal(message)
		if err != nil {
			t.Fatal(err)
		}
		var response *http.Response
		if checkIn {
			response, err = transport.DoCheckIn(ctx, bytes.NewReader(body))
		} else {
			response, err = transport.DoReportResultsAndFetchNext(ctx, bytes.NewReader(body))
		}
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = response.Body.Close() }()
		raw, err := io.ReadAll(response.Body)
		if err != nil || response.StatusCode != http.StatusOK {
			t.Fatalf("signed device request: status=%d error=%v", response.StatusCode, err)
		}
		return raw
	}
	commandUUID := func(raw []byte, kind string) string {
		t.Helper()
		var command struct {
			CommandUUID string
			Command     struct{ RequestType string }
		}
		if err := plist.Unmarshal(raw, &command); err != nil || command.Command.RequestType != kind || command.CommandUUID == "" {
			t.Fatalf("expected %s on the wire, got %q (parse error %v)", kind, command.Command.RequestType, err)
		}
		return command.CommandUUID
	}
	for _, fixture := range []struct {
		name, model, version string
		settingOff, wantDDM  bool
	}{
		{"eligible phone", "iPhone17,1", "26.1", false, true},
		{"eligible iPad", "iPad16,3", "26.1", false, true},
		{"eligible Mac", "MacBookPro18,1", "26.1", false, true},
		{"unsupported phone", "iPhone10,6", "14.8", false, false},
		{"iPad with automatic enablement off", "iPad16,3", "26.1", true, false},
	} {
		if fixture.settingOff {
			saveRuntimeSetting(ctx, t, pool, "mdm.declarative.automaticEnablement", "false")
		}
		issueSigner()
		channel := "auto-ddm-" + uuid.NewString()
		const topic = "com.apple.mgmt.test"
		send(map[string]any{"MessageType": "Authenticate", "UDID": channel, "Topic": topic}, true)
		send(map[string]any{"MessageType": "TokenUpdate", "UDID": channel, "Topic": topic, "PushMagic": "fixture-push", "Token": []byte{1, 2, 3}}, true)
		idle := map[string]any{"UDID": channel, "Status": "Idle"}
		info := commandUUID(send(idle, false), "DeviceInformation")
		raw := send(map[string]any{"UDID": channel, "Status": "Acknowledged", "CommandUUID": info,
			"QueryResponses": map[string]any{"ProductName": fixture.model, "OSVersion": fixture.version, "IsSupervised": true}}, false)
		if fixture.wantDDM {
			ddm := commandUUID(raw, "DeclarativeManagement")
			send(map[string]any{"UDID": channel, "Status": "Acknowledged", "CommandUUID": ddm}, false)
		} else if len(raw) != 0 {
			t.Fatalf("%s: unexpected command following the inventory reply", fixture.name)
		}
		if raw := send(idle, false); len(raw) != 0 {
			t.Fatalf("%s: repeated Idle should not queue another DDM activation", fixture.name)
		}
		var enabledBy string
		var count int
		if err := pool.QueryRow(ctx, `SELECT COALESCE(state.enabled_by,''), (SELECT count(*) FROM mdm_enrolment_queue q JOIN mdm_commands c ON c.id=q.command_id WHERE q.enrolment_id=e.id AND c.request_type='DeclarativeManagement') FROM mdm_enrolments e LEFT JOIN mdm_enrolment_declarative_state state ON state.enrolment_id=e.id WHERE e.device_channel_id=$1`, channel).Scan(&enabledBy, &count); err != nil {
			t.Fatal(err)
		}
		if fixture.wantDDM && (enabledBy != "automatic-enablement" || count != 1) || !fixture.wantDDM && (enabledBy != "" || count != 0) {
			t.Fatalf("%s: automatic enablement actor=%q, DDM command count=%d", fixture.name, enabledBy, count)
		}
	}
}

//go:build !no_testdb

package command

import (
	"bytes"
	"context"
	"fmt"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/commandorigin"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/micromdm/plist"
)

func TestPostgresQueueRedactsEveryResultSinkAndStatus(t *testing.T) {
	t.Parallel()
	harness := startCommandSchema(t)
	ctx := context.Background()
	cases := []struct {
		name, requestType, status string
		late, charRef, duplicate  bool
	}{
		{"security-ack", "SecurityInfo", "Acknowledged", false, false, false},
		{"device-ack", "DeviceInformation", "Acknowledged", false, false, false},
		{"enterprise-ack", "InstalledApplicationList", "Acknowledged", false, false, false},
		{"profile-notnow", "ProfileList", "NotNow", false, false, false},
		{"profile-error", "ProfileList", "Error", false, false, false},
		{"profile-format-error", "ProfileList", "CommandFormatError", false, false, false},
		{"late-duplicate", "ProfileList", "Acknowledged", true, false, false},
		{"character-reference", "ProfileList", "Acknowledged", false, true, false},
		{"shadowing-duplicate", "ProfileList", "Acknowledged", false, false, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			enrolment := seedQueueEnrolment(ctx, t, harness, "redact-"+tc.name)
			commandUUID := uuid.NewString()
			var observed [][]byte
			queue := NewPostgresQueue(harness.ApplicationPool(), func(_ context.Context, _ pgx.Tx, _ *mdmboundary.TargetMutationScope, _ uuid.UUID, result Result) error {
				observed = append(observed, append([]byte(nil), result.Raw...))
				return nil
			})
			if err := queue.Enqueue(ctx, commandorigin.Automatic("fixture"), QueueCommand{EnrolmentID: enrolment, UUID: commandUUID, RequestType: tc.requestType, Raw: []byte("request"), ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
				t.Fatal(err)
			}
			served, err := queue.ReportAndNext(ctx, enrolment, Result{Status: "Idle"})
			if err != nil || served.Command == nil || served.Command.UUID != commandUUID {
				t.Fatalf("serve=%#v err=%v", served, err)
			}
			if tc.late {
				plain, _ := plist.Marshal(map[string]any{"Status": "Acknowledged", "ProfileList": []any{}})
				if _, err := queue.ReportAndNext(ctx, enrolment, Result{CommandUUID: commandUUID, Status: "Acknowledged", Raw: plain}); err != nil {
					t.Fatal(err)
				}
			}
			cms, rotate, unlock := "sentinel-cms-"+tc.name, "sentinel-rotate-"+tc.name, "sentinel-unlock-"+tc.name
			raw := redactSentinelResult(t, tc.requestType, commandUUID, tc.status, "redact-"+tc.name, cms, rotate, unlock)
			if tc.charRef || tc.duplicate {
				key := "FDE_&#80;ersonalRecoveryKeyCMS"
				if tc.duplicate {
					key = "FDE_PersonalRecoveryKeyCMS"
				}
				raw = []byte(fmt.Sprintf(`<plist><dict><key>Status</key><string>%s</string><key>ProfileList</key><array/><key>%s</key><string>%s</string>%s</dict></plist>`, tc.status, key, cms, func() string {
					if tc.duplicate {
						return `<key>FDE_&#80;ersonalRecoveryKeyCMS</key><string>shadow-secret</string>`
					}
					return ""
				}()))
			}
			if _, err := queue.ReportAndNext(ctx, enrolment, Result{CommandUUID: commandUUID, Status: tc.status, Raw: raw}); err != nil {
				t.Fatal(err)
			}
			var current []byte
			if err := harness.ApplicationPool().QueryRow(ctx, `SELECT result.raw_payload FROM mdm_command_results result JOIN mdm_commands command ON command.id=result.command_id WHERE command.command_uuid=$1`, commandUUID).Scan(&current); err != nil {
				t.Fatal(err)
			}
			if !bytes.Contains(current, []byte("BrewMDMRedacted")) {
				t.Fatalf("current row has no marker: %q", current)
			}
			if tc.duplicate && !bytes.Contains(current, []byte("unparseable")) {
				t.Fatalf("duplicate was accepted: %q", current)
			}
			if tc.late && len(observed) != 1 {
				t.Fatalf("late duplicate reached observer: %d calls", len(observed))
			}
			if !tc.late && tc.status == "Acknowledged" && len(observed) != 1 {
				t.Fatalf("ack observer calls=%d", len(observed))
			}
			for _, marker := range []string{"FDE_PersonalRecoveryKeyCMS", "EncryptedNewRecoveryKey", "FileVaultUnlock", cms, rotate, unlock, "shadow-secret"} {
				if err := assertNoResultSinkMarker(ctx, harness, marker); err != nil {
					t.Fatal(err)
				}
				for _, body := range observed {
					if bytes.Contains(body, []byte(marker)) {
						t.Fatalf("observer leaked %q", marker)
					}
				}
			}
			if tc.requestType == "SecurityInfo" || tc.requestType == "DeviceInformation" || tc.requestType == "InstalledApplicationList" {
				var facts int
				if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_inventory_facts WHERE enrolment_id=$1`, enrolment).Scan(&facts); err != nil || facts == 0 {
					t.Fatalf("safe facts=%d err=%v", facts, err)
				}
			}
			if tc.requestType == "DeviceInformation" {
				var operatingSystem, version, model string
				var supervised bool
				if err := harness.ApplicationPool().QueryRow(ctx, `SELECT device.operating_system, device.os_version, device.model_identifier, enrolment.supervised FROM mdm_devices device JOIN mdm_enrolments enrolment USING (device_channel_id) WHERE enrolment.id=$1`, enrolment).Scan(&operatingSystem, &version, &model, &supervised); err != nil {
					t.Fatal(err)
				}
				if operatingSystem != "macOS" || version != "26.6.2" || model != "VirtualMac2,1" || !supervised {
					t.Fatalf("DeviceInformation target projection=%q %q %q supervised=%t", operatingSystem, version, model, supervised)
				}
			}
		})
	}
}

func redactSentinelResult(t *testing.T, requestType, commandUUID, status, udid, cms, rotate, unlock string) []byte {
	t.Helper()
	body := map[string]any{
		"Status":       status,
		"SecurityInfo": map[string]any{"FDE_PersonalRecoveryKeyCMS": cms, "FDE_Enabled": true},
		"RotateResult": map[string]any{"EncryptedNewRecoveryKey": rotate},
		"Details":      map[string]any{"FileVaultUnlock": map[string]any{"Password": unlock}},
	}
	switch requestType {
	case "DeviceInformation":
		body["CommandUUID"] = commandUUID
		body["UDID"] = udid
		body["QueryResponses"] = map[string]any{"UDID": udid, "Model": "VirtualMac2,1", "ProductName": "VirtualMac2,1", "OSVersion": "26.6.2", "IsSupervised": true}
	case "InstalledApplicationList":
		body["InstalledApplicationList"] = []any{map[string]any{"Identifier": "app.brewmdm.daemon", "ShortVersion": "1.2.3"}}
	case "ProfileList":
		body["ProfileList"] = []any{map[string]any{"PayloadIdentifier": "com.example.safe", "PayloadUUID": uuid.NewString()}}
	}
	raw, err := plist.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func assertNoResultSinkMarker(ctx context.Context, harness *testdb.Harness, marker string) error {
	checks := []struct {
		name, query string
		arg         any
	}{
		{"history", `SELECT count(*) FROM mdm_command_result_history WHERE position($1::bytea in raw_payload)>0`, []byte(marker)},
		{"current", `SELECT count(*) FROM mdm_command_results WHERE position($1::bytea in raw_payload)>0`, []byte(marker)},
		{"facts", `SELECT count(*) FROM mdm_inventory_facts WHERE strpos(value::text,$1)>0`, marker},
		{"audit", `SELECT count(*) FROM audit_events WHERE strpos(data::text,$1)>0`, marker},
		{"outbox", `SELECT count(*) FROM outbox_events WHERE strpos(payload::text,$1)>0`, marker},
	}
	for _, check := range checks {
		var count int
		if err := harness.ApplicationPool().QueryRow(ctx, check.query, check.arg).Scan(&count); err != nil {
			return fmt.Errorf("%s query: %w", check.name, err)
		}
		if count != 0 {
			return fmt.Errorf("%s persisted marker %q in %d rows", check.name, marker, count)
		}
	}
	return nil
}

package checkin

import (
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	mdmcommand "github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/layercompose"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiles"
	"github.com/micromdm/plist"
)

const checkoutReplayChannel = "fixture-checkout-profile-replay"

func checkoutInstall(t *testing.T, f *policyFixture, queue *mdmcommand.PostgresQueue, enrolment uuid.UUID, identifier, result string) string {
	t.Helper()
	var command, profileUUID string
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT c.command_uuid,p.profile_uuid::text FROM mdm_profile_assignments a JOIN mdm_profiles p ON p.id=a.desired_profile_id JOIN mdm_profile_command_ownership o ON o.assignment_id=a.id AND o.generation=a.generation JOIN mdm_enrolment_queue q ON q.id=o.queue_id JOIN mdm_commands c ON c.id=q.command_id WHERE a.enrolment_id=$1 AND a.profile_identifier=$2 AND c.request_type='InstallProfile' AND q.state='queued'`, enrolment, identifier).Scan(&command, &profileUUID); err != nil {
		t.Fatalf("queued install for %s: %v", identifier, err)
	}
	empty := []byte(`<plist version="1.0"><dict/></plist>`)
	reply, err := queue.ReportAndNext(f.ctx, enrolment, mdmcommand.Result{Status: "Idle"})
	for attempts := 0; err == nil && attempts < 16 && reply.Command != nil && reply.Command.UUID != command; attempts++ {
		reply, err = queue.ReportAndNext(f.ctx, enrolment, mdmcommand.Result{Status: "Error", CommandUUID: reply.Command.UUID, Raw: empty})
	}
	if err != nil || reply.Command == nil || reply.Command.UUID != command {
		t.Fatalf("serve install for %s: %v", identifier, err)
	}
	reply, err = queue.ReportAndNext(f.ctx, enrolment, mdmcommand.Result{Status: result, CommandUUID: command, Raw: empty})
	if err != nil {
		t.Fatal(err)
	}
	if result == "Acknowledged" {
		if reply.Command == nil || reply.Command.RequestType != "ProfileList" {
			t.Fatal("no profile observation after install")
		}
		raw, err := plist.Marshal(map[string]any{"ProfileList": []any{map[string]any{"PayloadIdentifier": identifier, "PayloadUUID": profileUUID}}})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := queue.ReportAndNext(f.ctx, enrolment, mdmcommand.Result{Status: "Acknowledged", CommandUUID: reply.Command.UUID, Raw: raw}); err != nil {
			t.Fatal(err)
		}
	}
	return command
}

func checkoutReplayProfile(t *testing.T, identifier string) []byte {
	t.Helper()
	raw, err := plist.Marshal(map[string]any{
		"PayloadType": "Configuration", "PayloadVersion": 1, "PayloadIdentifier": identifier,
		"PayloadUUID": uuid.NewString(), "PayloadDisplayName": "Replay fixture",
		"PayloadContent": []any{map[string]any{
			"PayloadType": "com.apple.wifi.managed", "PayloadVersion": 1, "PayloadIdentifier": identifier + ".wifi",
			"PayloadUUID": uuid.NewString(), "SSID_STR": "fixture-network", "EncryptionType": "None",
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func checkoutReplayServices(t *testing.T, f *policyFixture) (*profiles.Service, *profiles.PostgresStore, *layercompose.Authoring, *layercompose.Worker) {
	t.Helper()
	if _, err := f.h.ApplicationPool().Exec(f.ctx, `UPDATE mdm_devices SET operating_system='macOS',os_version='14.0',platform='macos',model_family='Mac' WHERE device_channel_id=$1`, checkoutReplayChannel); err != nil {
		t.Fatal(err)
	}
	validator, err := profiles.NewValidator(1 << 20)
	if err != nil {
		t.Fatal(err)
	}
	profileStore := profiles.NewPostgresStore(f.h.ApplicationPool(), audit.NewPostgresAppender())
	service, err := profiles.NewService(profileStore, validator)
	if err != nil {
		t.Fatal(err)
	}
	authoring := layercompose.NewAuthoring(f.h.ApplicationPool(), validator, nil)
	service.SetLayerAdapter(authoring)
	worker := layercompose.NewWorker(f.h.ApplicationPool(), profileStore, nil)
	t.Cleanup(func() { _ = worker.Close() })
	return service, profileStore, authoring, worker
}

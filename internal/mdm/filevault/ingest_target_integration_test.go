package filevault

import (
	"testing"

	"github.com/google/uuid"
	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func TestIngestOnlyEntersCustodyForPersistedMacDeviceEnrolment(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	source, err := dbschema.Source()
	if err != nil {
		t.Fatal(err)
	}
	pool := testdb.StartWithSchema(t, source).ApplicationPool()
	// An ordinary acknowledgement needs no escrow keys. The custody lock is
	// taken before any custody work and lets this test observe admission
	// without supplying a recovery key or building a secret response.
	service := &IngestService{enabled: true}
	for _, tc := range []struct {
		name, kind      string
		platform, model *string
		admitted        bool
	}{
		{"mac", "device", new("macos"), new("Mac"), true},
		{"ios", "device", new("ios"), new("iPhone"), false},
		{"unknown", "device", nil, nil, false},
		{"mac-user-enrolment", "user-enrollment-device", new("macos"), new("Mac"), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			channel, enrolment := "ingest-target-"+tc.name, uuid.New()
			if _, err := pool.Exec(ctx, `INSERT INTO mdm_devices(device_channel_id,platform,model_family) VALUES($1,$2,$3)`, channel, tc.platform, tc.model); err != nil {
				t.Fatal(err)
			}
			if _, err := pool.Exec(ctx, `INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,topic,push_magic,token_hex,token_update_tally)
 VALUES($1,$2,$2,$3,true,'com.example.test','magic','aa',1)`, enrolment, channel, tc.kind); err != nil {
				t.Fatal(err)
			}
			tx, err := pool.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = tx.Rollback(ctx) }()
			if err := service.Ingest(ctx, tx, IngestInput{DeviceChannelID: channel, EnrolmentID: enrolment, CommandID: uuid.New(), RequestType: "SecurityInfo", Status: "Acknowledged", InFlight: true}); err != nil {
				t.Fatal(err)
			}
			var admitted bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_locks WHERE pid=pg_backend_pid() AND locktype='advisory' AND granted)`).Scan(&admitted); err != nil {
				t.Fatal(err)
			}
			if admitted != tc.admitted {
				t.Fatalf("ordinary acknowledgement entered FileVault custody = %t, want %t", admitted, tc.admitted)
			}
		})
	}
}

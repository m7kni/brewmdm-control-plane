package mdm

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"testing"
	"testing/fstest"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func startUserEnrollmentFenceSchema(t *testing.T) *testdb.Harness {
	t.Helper()
	files := fstest.MapFS{}
	for _, name := range []string{"000000000000_common.sql", "000000000010_crypto.sql", "000000000020_auth.sql", "000000000040_endpoint_device.sql", "000000000180_mdm_enrolments.sql", "000000000182_mdm_credentials.sql", "000000001055_mdm_user_enrollment_fence.sql"} {
		content, err := fs.ReadFile(os.DirFS("../../db/schema"), name)
		if err != nil {
			t.Fatalf("read schema fragment %s: %v", name, err)
		}
		files[name] = &fstest.MapFile{Data: content}
	}
	source, err := appschema.Build(files)
	if err != nil {
		t.Fatalf("build MDM schema: %v", err)
	}
	return testdb.StartWithSchema(t, source)
}

func wantFence(t *testing.T, label string, err error, constraint string) {
	t.Helper()
	var pg *pgconn.PgError
	if !errors.As(err, &pg) || pg.Code != "23514" || pg.ConstraintName != constraint {
		t.Fatalf("%s: error = %v, want check violation %s", label, err, constraint)
	}
}

// A User Enrollment is stored and addressed by EnrollmentID alone. The
// database refuses every write that would join it to a serial number or UDID,
// mix it with a device-namespace channel, or correlate it to an owned device.
func TestUserEnrollmentIsKeyedByEnrollmentIDWithNoIdentifierJoin(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	harness := startUserEnrollmentFenceSchema(t)
	app := harness.ApplicationPool()
	now := time.Now().UTC().Truncate(time.Microsecond)
	insertEnrolment := func(id uuid.UUID, channel, kind string) error {
		_, err := app.Exec(ctx, `INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,topic,push_magic,token_hex,enabled,token_update_tally,last_seen_at,updated_at) VALUES($1,$2,$2,$3,'com.apple.mgmt.test','push','token',true,1,$4,$4)`, id, channel, kind, now)
		return err
	}

	// A User Enrollment device row carries no serial number or UDID.
	if _, err := app.Exec(ctx, `INSERT INTO mdm_devices(device_channel_id,model_identifier,operating_system,os_version,updated_at) VALUES('enrollment-1','iPhone17,1','ios','27.0',$1)`, now); err != nil {
		t.Fatal(err)
	}
	if err := insertEnrolment(testUUID(21), "enrollment-1", "user-enrollment-device"); err != nil {
		t.Fatalf("a User Enrollment without identifiers was refused: %v", err)
	}
	for _, column := range []string{"serial_number", "hardware_udid", "provisioning_udid"} {
		_, err := app.Exec(ctx, `UPDATE mdm_devices SET `+column+`='CLAIMED-1' WHERE device_channel_id='enrollment-1'`)
		wantFence(t, "set "+column+" on a User Enrollment device", err, "mdm_devices_user_enrollment_identity_check")
	}
	// An unrelated update of the same row is not an identifier write.
	if _, err := app.Exec(ctx, `UPDATE mdm_devices SET os_version='27.1',updated_at=$1 WHERE device_channel_id='enrollment-1'`, now); err != nil {
		t.Fatalf("an unrelated update was refused: %v", err)
	}

	// The same channel cannot be claimed by the other namespace, in either order.
	wantFence(t, "device enrolment on a User Enrollment channel", insertEnrolment(testUUID(22), "enrollment-1", "device"), "mdm_enrolments_user_enrollment_namespace_check")
	if _, err := app.Exec(ctx, `INSERT INTO mdm_devices(device_channel_id,serial_number,updated_at) VALUES('UDID-ONE','SERIAL-ONE',$1)`, now); err != nil {
		t.Fatal(err)
	}
	if err := insertEnrolment(testUUID(23), "UDID-ONE", "user-enrollment-device"); err == nil {
		t.Fatal("a User Enrollment claimed a channel whose device already has a serial number")
	} else {
		wantFence(t, "User Enrollment on an identified channel", err, "mdm_enrolments_user_enrollment_namespace_check")
	}
	if err := insertEnrolment(testUUID(24), "UDID-ONE", "device"); err != nil {
		t.Fatalf("an ordinary device enrolment was refused: %v", err)
	}

	// Correlation never promotes a User Enrollment, whatever the evidence.
	agent := uuid.New()
	if _, err := harness.MigrationPool().Exec(ctx, `INSERT INTO managed_endpoints (id, name, endpoint_update_variant, status, created_at) VALUES ($1, 'agent', 'test', 'active', clock_timestamp())`, agent); err != nil {
		t.Fatal(err)
	}
	insertCorrelation := func(channel, status, confidence string, agentID *uuid.UUID) error {
		_, err := app.Exec(ctx, `INSERT INTO mdm_agent_device_correlations(id,device_channel_id,agent_device_id,status,confidence,evidence,evidence_digest,evaluated_at) VALUES($1,$2,$3,$4,$5,'{}'::jsonb,decode(repeat('ab',32),'hex'),$6)`, uuid.New(), channel, agentID, status, confidence, now)
		return err
	}
	for _, status := range []string{"verified", "high"} {
		wantFence(t, status+" correlation of a User Enrollment", insertCorrelation("enrollment-1", status, status, &agent), "mdm_agent_device_correlations_user_enrollment_check")
	}
	if err := insertCorrelation("enrollment-1", "uncorrelated", "none", nil); err != nil {
		t.Fatalf("recording that a User Enrollment is uncorrelated was refused: %v", err)
	}
	if _, err := app.Exec(ctx, `UPDATE mdm_agent_device_correlations SET status='verified',confidence='verified',agent_device_id=$1 WHERE device_channel_id='enrollment-1'`, agent); err == nil {
		t.Fatal("an existing uncorrelated User Enrollment row was promoted by update")
	} else {
		wantFence(t, "promotion by update", err, "mdm_agent_device_correlations_user_enrollment_check")
	}
	if err := insertCorrelation("UDID-ONE", "high", "high", &agent); err != nil {
		t.Fatalf("an ordinary device correlation was refused: %v", err)
	}
}

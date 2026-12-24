package schema_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/schema/fingerprinttest"
)

func TestHostedPackageMigrationKeepsLegacyDeliveryUnmarked(t *testing.T) {
	current, err := cachedSchemaSource()
	if err != nil {
		t.Fatal(err)
	}
	index := slices.IndexFunc(current.Steps, func(step appschema.Step) bool {
		return strings.Contains(string(step.SQL), "CREATE TABLE mdm_hosted_package_deliveries (")
	})
	if index < 0 {
		t.Fatal("the hosted package issuance migration is missing")
	}
	ctx := t.Context()
	h := startEmptyParallel(t)
	prior := fingerprinttest.SnapshotSource(t, current, index)
	target := current
	if index+1 < len(current.Steps) {
		target = fingerprinttest.SnapshotSource(t, current, index+1)
	}
	fingerprinttest.Apply(ctx, t, h, prior)
	migration := h.MigrationPool()
	exec := func(statement string, args ...any) {
		t.Helper()
		if _, err := migration.Exec(ctx, statement, args...); err != nil {
			t.Fatal(err)
		}
	}
	enrolment, delivery := uuid.New(), uuid.New()
	channel := "fixture-hosted-migration-" + enrolment.String()
	exec(`INSERT INTO mdm_devices(device_channel_id,platform,model_family,operating_system,os_version,authentication_generation)
	      VALUES($1,'macos','Mac','macOS','26.0',gen_random_uuid())`, channel)
	exec(`INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type) VALUES($1,$2,$2,'device')`, enrolment, channel)
	exec(`INSERT INTO mdm_enterprise_application_deliveries
	      (id,enrolment_id,command_uuid,manifest_url,manifest,package_url,package_sha256,package_size,bundle_identifier,expected_version)
	      VALUES($1,$2,$3,'https://packages.example.test/mdm/v1/applications/00000000000000000000000000000001/manifest',
	      'retained fixture','https://packages.example.test/sample.pkg',sha256('retained fixture'),16,'com.example.fixture','1')`,
		delivery, enrolment, uuid.NewString())
	snapshot := func() string {
		t.Helper()
		var value string
		if err := migration.QueryRow(ctx, `SELECT to_jsonb(d)::text FROM mdm_enterprise_application_deliveries d WHERE id = $1`, delivery).Scan(&value); err != nil {
			t.Fatal(err)
		}
		return value
	}
	before := snapshot()
	fingerprinttest.Apply(ctx, t, h, target)
	if snapshot() != before {
		t.Fatal("the migration changed the existing delivery")
	}
	var marked bool
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM mdm_hosted_package_deliveries)`).Scan(&marked); err != nil || marked {
		t.Fatalf("expected no hosted issuance from migration: marked=%v, err=%v", marked, err)
	}
}

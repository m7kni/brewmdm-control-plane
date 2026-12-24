package quota

import (
	"context"
	"os"
	"testing"
	"testing/fstest"

	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func TestAdmissionQuotaSchemaProvidesRestrictedBudgetState(t *testing.T) {
	t.Parallel()
	harness := startQuotaSchema(t)
	ctx := context.Background()

	for _, relation := range []string{
		"admission_global_quota_buckets",
		"admission_resolved_identity_quota_buckets",
		"account_email_send_quota_bucket",
		"address_email_send_quota_buckets",
	} {
		var present bool
		if err := harness.ApplicationPool().QueryRow(ctx, "SELECT to_regclass($1) IS NOT NULL", relation).Scan(&present); err != nil {
			t.Fatalf("inspect admission quota relation %q: %v", relation, err)
		}
		if !present {
			t.Fatalf("admission quota relation %q is absent", relation)
		}
	}

	if _, err := harness.ApplicationPool().Exec(ctx, "CREATE TABLE quota_ddl_must_be_denied (id integer)"); err == nil {
		t.Fatal("application role created a quota relation")
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `
		INSERT INTO admission_global_quota_buckets (
			bucket_name, available_tokens, refilled_at, cooldown_until
		) VALUES ('tenant-email-login-request-global', 0, clock_timestamp(), clock_timestamp())`); err != nil {
		t.Fatalf("insert quota state with application role: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `
		UPDATE admission_global_quota_buckets
		SET bucket_name = 'tenant-email-confirm'
		WHERE bucket_name = 'tenant-email-login-request-global'`); err == nil {
		t.Fatal("application role rewrote a quota identity key")
	}
}

func startQuotaSchema(t *testing.T) *testdb.Harness {
	t.Helper()
	files := fstest.MapFS{}
	for _, name := range []string{
		"000000000000_common.sql", "000000000010_crypto.sql", "000000000020_auth.sql", "000000000030_audit_outbox.sql",
		"000000000040_endpoint_device.sql", "000000000041_device_revocation.sql", "000000000042_device_lifecycle.sql",
		"000000000050_inventory.sql", "000000000060_policy.sql", "000000000061_compliance.sql", "000000000073_admission_quotas.sql", "000000000075_operations.sql",
	} {
		content, err := os.ReadFile("../../db/schema/" + name) // #nosec G304 -- static test-owned fragment names.
		if err != nil {
			t.Fatalf("read schema fragment %s: %v", name, err)
		}
		files[name] = &fstest.MapFile{Data: content}
	}
	source, err := appschema.Build(files)
	if err != nil {
		t.Fatalf("build quota schema: %v", err)
	}
	return testdb.StartWithSchema(t, source)
}

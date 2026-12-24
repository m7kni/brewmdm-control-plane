package device

import (
	"context"
	"testing"

	"github.com/google/uuid"
)

func TestEnrollmentClaimPersistsSystemKeychainRootHelperCustody(t *testing.T) {
	t.Parallel()
	harness := startDeviceSchema(t)
	ctx := context.Background()

	claimID, deviceID, keyID := uuid.NewString(), uuid.NewString(), uuid.NewString()
	const custody = "system-keychain-root-helper/v1"
	if _, err := harness.ApplicationPool().Exec(ctx, `
		INSERT INTO device_enrollment_claims (
			id, reserved_device_id, reserved_key_id, secret_digest, locator_digest,
			public_key, key_fingerprint, proposed_name, endpoint_update_variant, device_identity_custody,
			status, created_at, expires_at
		) VALUES (
			$1, $2, $3, $4, $5, $6, $7, 'custody-test', 'test', $8,
			'pending', clock_timestamp(), clock_timestamp() + interval '1 hour'
		)`,
		claimID, deviceID, keyID, []byte("secret"), []byte("locator"), []byte("public-key"), []byte("fingerprint"), custody); err != nil {
		t.Fatalf("create enrollment claim with custody: %v", err)
	}

	var stored string
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT device_identity_custody FROM device_enrollment_claims WHERE id = $1`, claimID).Scan(&stored); err != nil {
		t.Fatalf("read persisted enrollment custody: %v", err)
	}
	if stored != custody {
		t.Fatalf("persisted enrollment custody = %q, want %q", stored, custody)
	}
}

func TestEnrollmentClaimCustodyFailsClosed(t *testing.T) {
	t.Parallel()
	harness := startDeviceSchema(t)
	ctx := context.Background()

	for _, test := range []struct {
		name    string
		custody *string
	}{
		{name: "absent"},
		{name: "unknown version", custody: ptr("system-keychain-root-helper/v2")},
		{name: "unknown custodian", custody: ptr("hardware-attested/v1")},
	} {
		t.Run(test.name, func(t *testing.T) {
			claimID, deviceID, keyID := uuid.NewString(), uuid.NewString(), uuid.NewString()
			var err error
			if test.custody == nil {
				_, err = harness.ApplicationPool().Exec(ctx, `
					INSERT INTO device_enrollment_claims (
						id, reserved_device_id, reserved_key_id, secret_digest, locator_digest,
						public_key, key_fingerprint, proposed_name, endpoint_update_variant, status, created_at, expires_at
					) VALUES (
						$1, $2, $3, $4, $5, $6, $7, 'custody-test', 'test',
						'pending', clock_timestamp(), clock_timestamp() + interval '1 hour'
					)`, claimID, deviceID, keyID, []byte("secret"), []byte("locator"), []byte("public-key"), []byte("fingerprint"))
			} else {
				_, err = harness.ApplicationPool().Exec(ctx, `
					INSERT INTO device_enrollment_claims (
						id, reserved_device_id, reserved_key_id, secret_digest, locator_digest,
						public_key, key_fingerprint, proposed_name, endpoint_update_variant, device_identity_custody,
						status, created_at, expires_at
					) VALUES (
						$1, $2, $3, $4, $5, $6, $7, 'custody-test', 'test', $8,
						'pending', clock_timestamp(), clock_timestamp() + interval '1 hour'
					)`, claimID, deviceID, keyID, []byte("secret"), []byte("locator"), []byte("public-key"), []byte("fingerprint"), *test.custody)
			}
			if err == nil {
				t.Fatal("database accepted an enrollment claim without an exact supported custody identifier")
			}
		})
	}
}

func ptr(value string) *string { return &value }

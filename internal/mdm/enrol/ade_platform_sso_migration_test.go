package enrol

import (
	"bytes"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/schema/fingerprinttest"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

// The forward step adds an empty table whose checks hold the challenge state
// machine, which the application role may write and the delivery role may not
// read, and the upgraded catalog equals a fresh one.
func TestADEPlatformSSOChallengeMigration(t *testing.T) {
	t.Parallel()
	current, err := dbschema.Source()
	if err != nil {
		t.Fatal(err)
	}
	index := slices.IndexFunc(current.Steps, func(step appschema.Step) bool {
		return bytes.Contains(step.SQL, []byte("CREATE TABLE mdm_ade_psso_challenges"))
	})
	if index < 0 {
		t.Fatal("missing the Platform SSO challenge migration")
	}
	previous := fingerprinttest.SnapshotSource(t, current, index)
	target := current
	if index+1 < len(current.Steps) {
		target = fingerprinttest.SnapshotSource(t, current, index+1)
	}
	ctx := t.Context()
	fresh := fingerprinttest.CatalogFingerprint(ctx, t, testdb.StartWithSchema(t, target))
	h := testdb.StartWithSchema(t, previous)
	fingerprinttest.Apply(ctx, t, h, target)
	if got := fingerprinttest.CatalogFingerprint(ctx, t, h); !bytes.Equal(got, fresh) {
		t.Fatal("upgraded catalog differs from a fresh schema")
	}
	app := h.ApplicationPool()
	var empty bool
	if err := app.QueryRow(ctx, `SELECT NOT EXISTS (SELECT FROM mdm_ade_psso_challenges)`).Scan(&empty); err != nil || !empty {
		t.Fatalf("forward migration should add an empty application-readable table: empty=%v error=%v", empty, err)
	}
	if _, err := h.MigrationPool().Exec(ctx, `INSERT INTO mdm_ade_sync_state (server_id, credential_version) VALUES ('server', 'v1');
INSERT INTO mdm_ade_profiles (server_id, profile_uuid, platform, os_major, os_minor, definition) VALUES ('server', 'profile', 'macos', 27, 0, '{}')`); err != nil {
		t.Fatal(err)
	}
	const insert = `INSERT INTO mdm_ade_psso_challenges (server_id, serial_number, udid, profile_uuid, policy_sha256, attempt_id, start_sha256, continuation_sha256, state, issued_at, expires_at, started_at, authenticated_at, redeemed_at)
 VALUES ('server', $1::text, 'UDID', 'profile', decode(repeat('ab', 32), 'hex'), gen_random_uuid(), sha256(convert_to($1::text, 'UTF8')), $3::bytea, $2::text, clock_timestamp(), clock_timestamp() + interval '1 minute', $4::timestamptz, $5::timestamptz, $6::timestamptz)`
	refused := func(err error, code string) {
		t.Helper()
		var dbErr *pgconn.PgError
		if !errors.As(err, &dbErr) || dbErr.Code != code {
			t.Fatalf("wanted SQLSTATE %s, got %v", code, err)
		}
	}
	digest := []byte("0123456789abcdef0123456789abcdef")
	clock := pgtype.Timestamptz{Time: time.Now(), Valid: true}
	unset := pgtype.Timestamptz{}
	at := func(set bool) pgtype.Timestamptz {
		if set {
			return clock
		}
		return unset
	}
	for name, row := range map[string][]any{
		"issued but started":             {"S1", "issued", nil, true, false, false},
		"started without start time":     {"S2", "started", nil, false, false, false},
		"authenticated, no continuation": {"S3", "authenticated", nil, true, true, false},
		"started with a continuation":    {"S4", "started", digest, true, false, false},
		"redeemed without redeem time":   {"S5", "redeemed", digest, true, true, false},
		"unknown state":                  {"S6", "spent", digest, true, true, true},
	} {
		var continuation any
		if row[2] != nil {
			continuation = row[2]
		}
		_, err := app.Exec(ctx, insert, row[0], row[1], continuation, at(row[3].(bool)), at(row[4].(bool)), at(row[5].(bool)))
		if err == nil {
			t.Fatalf("%s: inconsistent challenge stored", name)
		}
		refused(err, "23514")
	}
	if _, err := app.Exec(ctx, insert, "S7", "redeemed", digest, clock, clock, clock); err != nil {
		t.Fatalf("consistent redeemed challenge refused: %v", err)
	}
	_, err = app.Exec(ctx, `DELETE FROM mdm_ade_psso_challenges`)
	refused(err, "42501")
	_, err = h.DeliveryPool().Exec(ctx, `SELECT serial_number FROM mdm_ade_psso_challenges`)
	refused(err, "42501")
	// Deleting the ADE profile retires its challenges.
	if _, err := h.MigrationPool().Exec(ctx, `DELETE FROM mdm_ade_profiles WHERE profile_uuid='profile'`); err != nil {
		t.Fatal(err)
	}
	if err := app.QueryRow(ctx, `SELECT NOT EXISTS (SELECT FROM mdm_ade_psso_challenges)`).Scan(&empty); err != nil || !empty {
		t.Fatalf("profile deletion left challenges: %v", err)
	}
}

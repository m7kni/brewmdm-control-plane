package schema_test

import (
	"bytes"
	"errors"
	"fmt"
	"slices"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/schema/fingerprinttest"
)

const readerCapabilitySetsMigration = "170"

// TestDeviceReaderCapabilitySetsMigration170WidensToTheV2Vocabulary walks a
// populated predecessor forward: the stored sets are untouched, and both
// capability columns then accept exactly the sets the V2 reader capability
// candidate accepts (#1416).
func TestDeviceReaderCapabilitySetsMigration170WidensToTheV2Vocabulary(t *testing.T) {
	ctx := t.Context()
	current, err := cachedSchemaSource()
	if err != nil {
		t.Fatal(err)
	}
	index := slices.IndexFunc(current.Steps, func(s appschema.Step) bool { return s.ID == readerCapabilitySetsMigration })
	if index < 0 {
		t.Fatal("missing device reader capability sets migration " + readerCapabilitySetsMigration)
	}
	prior := fingerprinttest.SnapshotSource(t, current, index)
	target := current
	if index+1 < len(current.Steps) {
		target = fingerprinttest.SnapshotSource(t, current, index+1)
	}
	h := startEmptyParallel(t)
	fingerprinttest.Apply(ctx, t, h, target)
	fresh := fingerprinttest.CatalogFingerprint(ctx, t, h)
	h.Reset(t)
	fingerprinttest.Apply(ctx, t, h, prior)

	app := h.ApplicationPool()
	ownerID, deviceID, keyID := uuid.New(), uuid.New(), uuid.New()
	if _, err := h.MigrationPool().Exec(ctx, `INSERT INTO users (id, role, state) VALUES ($1,'owner','active')`, ownerID); err != nil {
		t.Fatal(err)
	}
	if _, err := app.Exec(ctx, `INSERT INTO managed_endpoints (id, name, endpoint_update_variant, status, enrollment_approving_owner_user_id, created_at)
		VALUES ($1, 'Reader capability predecessor', 'test', 'active', $2, now())`, deviceID, ownerID); err != nil {
		t.Fatal(err)
	}
	if _, err := app.Exec(ctx, `INSERT INTO device_keys (id, device_id, generation, public_key, status, created_at)
		VALUES ($1, $2, 1, $3, 'active', now())`, keyID, deviceID, bytes.Repeat([]byte{1}, 65)); err != nil {
		t.Fatal(err)
	}
	var token byte
	insertChallenge := func(set []string) (uuid.UUID, error) {
		id := uuid.New()
		_, err := app.Exec(ctx, `INSERT INTO device_authentication_challenges (id, device_id, key_id, challenge_digest, body_digest, reader_capabilities, purpose, status, issued_at, expires_at, consumed_at)
			VALUES ($1, $2, $3, $4, $4, $5, 'device-session', 'consumed', now(), now() + interval '1 minute', now())`, id, deviceID, keyID, bytes.Repeat([]byte{2}, 32), set)
		return id, err
	}
	insertSession := func(challenge uuid.UUID, set []string) error {
		token++
		_, err := app.Exec(ctx, `INSERT INTO device_sessions (id, device_id, key_id, authentication_challenge_id, reader_capabilities, token_digest, status, created_at, last_seen_at, idle_expires_at, absolute_expires_at)
			VALUES ($1, $2, $3, $4, $5, $6, 'active', now(), now(), now() + interval '1 minute', now() + interval '1 minute')`, uuid.New(), deviceID, keyID, challenge, set, bytes.Repeat([]byte{token}, 32))
		return err
	}
	refused := func(err error, constraint string) bool {
		var pgErr *pgconn.PgError
		return errors.As(err, &pgErr) && pgErr.Code == "23514" && pgErr.ConstraintName == constraint
	}
	const (
		challengeCheck = "device_authentication_challenges_reader_capabilities_check"
		sessionCheck   = "device_sessions_reader_capabilities_check"
		upgradeSafety  = "upgrade-safety-reader/v1"
		ceilings       = "version-ceilings-enforcement/v1"
	)
	seed := func(set []string) uuid.UUID {
		t.Helper()
		challenge, err := insertChallenge(set)
		if err != nil {
			t.Fatalf("seed challenge %v: %v", set, err)
		}
		if err := insertSession(challenge, set); err != nil {
			t.Fatalf("seed session %v: %v", set, err)
		}
		return challenge
	}
	seed([]string{})
	seed([]string{upgradeSafety})
	// The predecessor refuses a set the V2 candidate accepts.
	if _, err := insertChallenge([]string{ceilings}); !refused(err, challengeCheck) {
		t.Fatalf("predecessor challenge with the ceilings capability: want CHECK violation, got %v", err)
	}
	readEvidence := func() string {
		t.Helper()
		var evidence string
		if err := app.QueryRow(ctx, `SELECT string_agg(c.xmin::text || to_jsonb(c)::text || s.xmin::text || to_jsonb(s)::text, '|' ORDER BY c.id)
			FROM device_authentication_challenges AS c JOIN device_sessions AS s ON s.authentication_challenge_id = c.id`).Scan(&evidence); err != nil {
			t.Fatal(err)
		}
		return evidence
	}
	before := readEvidence()

	fingerprinttest.Apply(ctx, t, h, target)
	assertMigrationState(ctx, t, h, target, index+1)
	if after := readEvidence(); after != before {
		t.Fatal("migration rewrote stored challenges or sessions")
	}
	if got := fingerprinttest.CatalogFingerprint(ctx, t, h); !bytes.Equal(got, fresh) {
		t.Fatal("upgraded catalog differs from fresh target")
	}
	for _, set := range [][]string{{}, {upgradeSafety}, {ceilings}, {upgradeSafety, ceilings}} {
		seed(set)
	}
	for _, set := range [][]string{{ceilings, upgradeSafety}, {ceilings, ceilings}, {upgradeSafety, upgradeSafety}, {"unknown-reader/v1"}, {upgradeSafety, ceilings, "unknown-reader/v1"}, {""}} {
		t.Run(fmt.Sprintf("refuses %v", set), func(t *testing.T) {
			if _, err := insertChallenge(set); !refused(err, challengeCheck) {
				t.Errorf("challenge: want CHECK violation, got %v", err)
			}
			challenge, err := insertChallenge([]string{})
			if err != nil {
				t.Fatal(err)
			}
			if err := insertSession(challenge, set); !refused(err, sessionCheck) {
				t.Errorf("session: want CHECK violation, got %v", err)
			}
		})
	}
	if _, err := app.Exec(ctx, `INSERT INTO device_authentication_challenges (id, device_id, key_id, challenge_digest, body_digest, reader_capabilities, purpose, status, issued_at, expires_at)
		VALUES ($1, $2, $3, $4, $4, ARRAY['version-ceilings-enforcement/v1', NULL]::text[], 'device-session', 'failed', now(), now() + interval '1 minute')`, uuid.New(), deviceID, keyID, bytes.Repeat([]byte{2}, 32)); !refused(err, challengeCheck) {
		t.Fatalf("challenge with a NULL member: want CHECK violation, got %v", err)
	}
}

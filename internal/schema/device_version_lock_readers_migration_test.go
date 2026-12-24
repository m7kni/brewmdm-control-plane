package schema_test

import (
	"bytes"
	"errors"
	"slices"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/schema/fingerprinttest"
)

func TestDeviceVersionLockReaderCapabilityMigrationPreservesHistory(t *testing.T) {
	const (
		challengeCheck = "device_authentication_challenges_reader_capabilities_check"
		sessionCheck   = "device_sessions_reader_capabilities_check"
		scripts        = "managed-scripts-reader/v2"
		tap            = "managed-tap-trust-reader/v1"
		safety         = "upgrade-safety-reader/v1"
		ceilings       = "version-ceilings-enforcement/v1"
		lock           = "version-locking-visibility/v1"
	)
	current, err := cachedSchemaSource()
	if err != nil {
		t.Fatal(err)
	}
	index := slices.IndexFunc(current.Steps, func(step appschema.Step) bool { return step.ID == "258" })
	if index < 0 {
		t.Fatal("device version-lock reader capability migration 258 is missing")
	}
	target := current
	if index+1 < len(current.Steps) {
		target = fingerprinttest.SnapshotSource(t, current, index+1)
	}
	prior := fingerprinttest.SnapshotSource(t, current, index)
	h := startEmptyParallel(t)
	ctx := t.Context()
	fingerprinttest.Apply(ctx, t, h, target)
	fresh := fingerprinttest.CatalogFingerprint(ctx, t, h)
	h.Reset(t)
	fingerprinttest.Apply(ctx, t, h, prior)

	app := h.ApplicationPool()
	ownerID, deviceID, keyID := uuid.New(), uuid.New(), uuid.New()
	if _, err := h.MigrationPool().Exec(ctx, `INSERT INTO users (id,role,state) VALUES ($1,'owner','active')`, ownerID); err != nil {
		t.Fatal(err)
	}
	if _, err := app.Exec(ctx, `INSERT INTO managed_endpoints (id,name,endpoint_update_variant,status,enrollment_approving_owner_user_id,created_at,platform,homebrew_prefix) VALUES ($1,'Version lock readers fixture','test','active',$2,now(),'macos','/opt/homebrew')`, deviceID, ownerID); err != nil {
		t.Fatal(err)
	}
	if _, err := app.Exec(ctx, `INSERT INTO device_keys (id,device_id,generation,public_key,status,created_at) VALUES ($1,$2,1,$3,'active',now())`, keyID, deviceID, bytes.Repeat([]byte{1}, 65)); err != nil {
		t.Fatal(err)
	}
	insertChallenge := func(set []string, nullMember bool) (uuid.UUID, error) {
		id := uuid.New()
		_, err := app.Exec(ctx, `INSERT INTO device_authentication_challenges (id,device_id,key_id,challenge_digest,body_digest,reader_capabilities,purpose,status,issued_at,expires_at,consumed_at)
			VALUES ($1,$2,$3,$4,$4,CASE WHEN $6 THEN array_append($5::text[],NULL) ELSE $5::text[] END,'device-session','consumed',now(),now()+interval '1 minute',now())`, id, deviceID, keyID, bytes.Repeat([]byte{2}, 32), set, nullMember)
		return id, err
	}
	var token byte
	insertSession := func(challengeID uuid.UUID, set []string, nullMember bool) error {
		token++
		_, err := app.Exec(ctx, `INSERT INTO device_sessions (id,device_id,key_id,authentication_challenge_id,reader_capabilities,token_digest,status,created_at,last_seen_at,idle_expires_at,absolute_expires_at)
			VALUES ($1,$2,$3,$4,CASE WHEN $7 THEN array_append($5::text[],NULL) ELSE $5::text[] END,$6,'active',now(),now(),now()+interval '1 minute',now()+interval '1 minute')`, uuid.New(), deviceID, keyID, challengeID, set, bytes.Repeat([]byte{token}, 32), nullMember)
		return err
	}
	seed := func(set []string) uuid.UUID {
		t.Helper()
		challenge, err := insertChallenge(set, false)
		if err != nil {
			t.Fatalf("challenge set %v: %v", set, err)
		}
		if err := insertSession(challenge, set, false); err != nil {
			t.Fatalf("session set %v: %v", set, err)
		}
		return challenge
	}
	requireRefusal := func(err error, code, constraint string) {
		t.Helper()
		var postgres *pgconn.PgError
		if !errors.As(err, &postgres) || postgres.Code != code || postgres.ConstraintName != constraint {
			t.Fatalf("want SQLSTATE %s constraint %q; got %v", code, constraint, err)
		}
	}
	refuse := func(set []string, nullMember bool) {
		t.Helper()
		_, err := insertChallenge(set, nullMember)
		requireRefusal(err, "23514", challengeCheck)
		legacy, err := insertChallenge([]string{}, false)
		if err != nil {
			t.Fatal(err)
		}
		requireRefusal(insertSession(legacy, set, nullMember), "23514", sessionCheck)
	}

	// Use all predecessor subsets, including the independently admitted tap and script readers.
	oldVocabulary := []string{scripts, tap, safety, ceilings}
	for mask := range 1 << len(oldVocabulary) {
		set := []string{}
		for bit, capability := range oldVocabulary {
			if mask&(1<<bit) != 0 {
				set = append(set, capability)
			}
		}
		seed(set)
	}
	refuse([]string{lock}, false)
	readEvidence := func() string {
		t.Helper()
		var evidence string
		if err := app.QueryRow(ctx, `SELECT string_agg(c.xmin::text || to_jsonb(c)::text || s.xmin::text || to_jsonb(s)::text, '|' ORDER BY c.id) FROM device_authentication_challenges c JOIN device_sessions s ON s.authentication_challenge_id=c.id`).Scan(&evidence); err != nil {
			t.Fatal(err)
		}
		return evidence
	}
	legacyEvidence := readEvidence()
	fingerprinttest.Apply(ctx, t, h, target)
	assertMigrationState(ctx, t, h, target, index+1)
	if readEvidence() != legacyEvidence {
		t.Fatal("upgrade rewrote authenticated capability evidence")
	}
	if got := fingerprinttest.CatalogFingerprint(ctx, t, h); !bytes.Equal(got, fresh) {
		t.Fatal("upgraded catalog differs from fresh target")
	}

	for _, set := range [][]string{{lock}, {safety, lock}, {ceilings, lock}, {safety, ceilings, lock}} {
		challengeID := seed(set)
		var storedChallenge, storedSession []string
		if err := app.QueryRow(ctx, `SELECT c.reader_capabilities,s.reader_capabilities FROM device_authentication_challenges c JOIN device_sessions s ON s.authentication_challenge_id=c.id WHERE c.id=$1`, challengeID).Scan(&storedChallenge, &storedSession); err != nil || !slices.Equal(storedChallenge, set) || !slices.Equal(storedSession, set) {
			t.Fatalf("challenge=%v session=%v want=%v: %v", storedChallenge, storedSession, set, err)
		}
		// The proposed replacement array is itself valid: refusal is app-role UPDATE authority.
		_, err := app.Exec(ctx, `UPDATE device_authentication_challenges SET reader_capabilities=ARRAY[]::text[] WHERE id=$1`, challengeID)
		requireRefusal(err, "42501", "")
		_, err = app.Exec(ctx, `UPDATE device_sessions SET reader_capabilities=ARRAY[]::text[] WHERE authentication_challenge_id=$1`, challengeID)
		requireRefusal(err, "42501", "")
	}
	for _, set := range [][]string{{scripts, lock}, {tap, lock}, {lock, ceilings}, {lock, lock}, {lock, "unknown-reader/v1"}} {
		refuse(set, false)
	}
	refuse([]string{lock}, true)
}

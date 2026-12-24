package schema_test

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/schema/fingerprinttest"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func TestDeviceLocalHomebrewWritesReaderCapabilityMigration(t *testing.T) {
	const (
		local    = "local-homebrew-writes-reader/v1"
		scripts  = "managed-scripts-reader/v2"
		tap      = "managed-tap-trust-reader/v1"
		safety   = "upgrade-safety-reader/v1"
		ceilings = "version-ceilings-enforcement/v1"
		lock     = "version-locking-visibility/v1"
	)
	legacy := readerSetLiterals(nil, []string{scripts, tap, safety, ceilings})
	legacy = append(legacy,
		"{"+lock+"}",
		"{"+safety+","+lock+"}",
		"{"+ceilings+","+lock+"}",
		"{"+safety+","+ceilings+","+lock+"}",
	)
	// V6 requires the local-write reader. Its four independently negotiated
	// readers are optional, in byte order. The older tap-trust reader is not one of them.
	v6 := readerSetLiterals([]string{local}, []string{scripts, safety, ceilings, lock})
	verify := func(t *testing.T, f persistedReaderSetFixture) {
		t.Helper()
		for _, set := range v6 {
			challengeID := f.persist(t, set)
			if set == v6[0] {
				// The replacement would satisfy either CHECK, so the app role
				// must be denied by column privileges, not validation.
				_, err := f.app.Exec(t.Context(), `UPDATE device_authentication_challenges SET reader_capabilities='{}' WHERE id=$1`, challengeID)
				requireReaderSetError(t, "challenge update", err, "42501", "", "")
				_, err = f.app.Exec(t.Context(), `UPDATE device_sessions SET reader_capabilities='{}' WHERE authentication_challenge_id=$1`, challengeID)
				requireReaderSetError(t, "session update", err, "42501", "", "")
			}
		}
		for _, set := range legacy {
			f.persist(t, set)
		}
		for _, set := range []string{
			"{" + safety + "," + local + "}",              // local is not first
			"{" + local + "," + lock + "," + safety + "}", // optional terms are not ordered
			"{" + local + "," + tap + "}",                 // v9 does not carry tap trust
			"{" + scripts + "," + lock + "}",              // not a legacy set; local is required for this combination
			"{" + tap + "," + lock + "}",                  // not a legacy set either
			"{" + lock + "," + safety + "}",               // legacy still requires exact ordering
			"{" + local + "," + local + "}",               // duplicate required term
			"{" + local + "," + lock + "," + lock + "}",   // duplicate optional term
			"{" + local + ",unknown-reader/v1}",           // unknown token
			"{" + local + `,""}`,                          // empty token
			`{"` + local + ` "}`,                          // whitespace is not normalised
			"{" + local + ",NULL}",                        // NULL element
			"{NULL}",                                      // NULL-only set
			"[0:0]={" + local + "}",                       // non-canonical lower bound
			"{{" + local + "},{" + safety + "}}",          // not one-dimensional
		} {
			f.refuse(t, set)
		}
		f.refuse(t, nil) // SQL NULL, not the historically valid empty array.
	}

	current := currentSchemaCached(t)
	index := slices.IndexFunc(current.Steps, func(step appschema.Step) bool { return step.ID == "261" })
	target := current
	if index >= 0 && index+1 < len(current.Steps) {
		target = fingerprinttest.SnapshotSource(t, current, index+1)
	}
	h := startEmptyParallel(t)
	var cleanCatalog []byte
	if !t.Run("clean", func(t *testing.T) {
		// The test-only comparator uses the unchanged canonical schema and
		// fails at the first v6 insert, not on a missing migration file.
		fingerprinttest.Apply(t.Context(), t, h, target)
		verify(t, newPersistedReaderSetFixture(t, h))
		cleanCatalog = fingerprinttest.CatalogFingerprint(t.Context(), t, h)
	}) {
		return
	}
	t.Run("forward", func(t *testing.T) {
		if index < 0 {
			t.Fatal("missing device local Homebrew writes reader migration 261")
		}
		prior := fingerprinttest.SnapshotSource(t, current, index)
		h.Reset(t)
		fingerprinttest.Apply(t.Context(), t, h, prior)
		f := newPersistedReaderSetFixture(t, h)
		for _, set := range legacy {
			f.persist(t, set)
		}
		f.refuse(t, v6[0])
		before := f.evidence(t)
		fingerprinttest.Apply(t.Context(), t, h, target)
		assertMigrationState(t.Context(), t, h, target, index+1)
		if f.evidence(t) != before {
			t.Fatal("migration rewrote predecessor challenges or sessions")
		}
		if got := fingerprinttest.CatalogFingerprint(t.Context(), t, h); !bytes.Equal(got, cleanCatalog) {
			t.Fatal("forward catalogue differs from the clean target")
		}
		verify(t, f)
	})
}

func readerSetLiterals(required, optional []string) []string {
	sets := make([]string, 0, 1<<len(optional))
	for mask := range 1 << len(optional) {
		set := slices.Clone(required)
		for bit, term := range optional {
			if mask&(1<<bit) != 0 {
				set = append(set, term)
			}
		}
		sets = append(sets, "{"+strings.Join(set, ",")+"}")
	}
	return sets
}

type persistedReaderSetFixture struct {
	app             *pgxpool.Pool
	deviceID, keyID uuid.UUID
}

func newPersistedReaderSetFixture(t *testing.T, h *testdb.Harness) persistedReaderSetFixture {
	t.Helper()
	ctx := t.Context()
	ownerID := uuid.New()
	f := persistedReaderSetFixture{app: h.ApplicationPool(), deviceID: uuid.New(), keyID: uuid.New()}
	if _, err := h.MigrationPool().Exec(ctx, `INSERT INTO users (id,role,state) VALUES ($1,'owner','active')`, ownerID); err != nil {
		t.Fatal(err)
	}
	if _, err := f.app.Exec(ctx, `INSERT INTO managed_endpoints (id,name,endpoint_update_variant,status,enrollment_approving_owner_user_id,created_at,platform,homebrew_prefix) VALUES ($1,'Local writes reader fixture','test','active',$2,now(),'macos','/opt/homebrew')`, f.deviceID, ownerID); err != nil {
		t.Fatal(err)
	}
	if _, err := f.app.Exec(ctx, `INSERT INTO device_keys (id,device_id,generation,public_key,status,created_at) VALUES ($1,$2,1,$3,'active',now())`, f.keyID, f.deviceID, bytes.Repeat([]byte{1}, 65)); err != nil {
		t.Fatal(err)
	}
	return f
}

func (f persistedReaderSetFixture) challenge(t *testing.T, set any) (uuid.UUID, error) {
	t.Helper()
	id := uuid.New()
	digest := sha256.Sum256(id[:])
	_, err := f.app.Exec(t.Context(), `INSERT INTO device_authentication_challenges (id,device_id,key_id,challenge_digest,body_digest,reader_capabilities,purpose,status,issued_at,expires_at,consumed_at)
		VALUES ($1,$2,$3,$4,$4,$5::text::text[],'device-session','consumed',now(),now()+interval '1 minute',now())`, id, f.deviceID, f.keyID, digest[:], set)
	return id, err
}

func (f persistedReaderSetFixture) session(t *testing.T, challengeID uuid.UUID, set any) error {
	t.Helper()
	id := uuid.New()
	digest := sha256.Sum256(id[:])
	_, err := f.app.Exec(t.Context(), `INSERT INTO device_sessions (id,device_id,key_id,authentication_challenge_id,reader_capabilities,token_digest,status,created_at,last_seen_at,idle_expires_at,absolute_expires_at)
		VALUES ($1,$2,$3,$4,$5::text::text[],$6,'active',now(),now(),now()+interval '1 minute',now()+interval '1 minute')`, id, f.deviceID, f.keyID, challengeID, set, digest[:])
	return err
}

func (f persistedReaderSetFixture) persist(t *testing.T, set string) uuid.UUID {
	t.Helper()
	challengeID, err := f.challenge(t, set)
	if err != nil {
		t.Fatalf("insert challenge with reader set %s: %v", set, err)
	}
	if err := f.session(t, challengeID, set); err != nil {
		t.Fatalf("insert session with reader set %s: %v", set, err)
	}
	var challenge, session string
	err = f.app.QueryRow(t.Context(), `SELECT c.reader_capabilities::text,s.reader_capabilities::text FROM device_authentication_challenges c JOIN device_sessions s ON s.authentication_challenge_id=c.id WHERE c.id=$1`, challengeID).Scan(&challenge, &session)
	if err != nil || challenge != set || session != set {
		t.Fatalf("stored challenge=%q session=%q want=%q: %v", challenge, session, set, err)
	}
	return challengeID
}

func (f persistedReaderSetFixture) refuse(t *testing.T, set any) {
	t.Helper()
	_, challengeErr := f.challenge(t, set)
	// A valid predecessor challenge isolates the session CHECK from its FK.
	challengeID, err := f.challenge(t, "{}")
	if err != nil {
		t.Fatal(err)
	}
	sessionErr := f.session(t, challengeID, set)
	if set == nil {
		requireReaderSetError(t, "NULL challenge readers", challengeErr, "23502", "", "reader_capabilities")
		requireReaderSetError(t, "NULL session readers", sessionErr, "23502", "", "reader_capabilities")
		return
	}
	t.Logf("checking refusal of %s", set)
	requireReaderSetError(t, "challenge", challengeErr, "23514", "device_authentication_challenges_reader_capabilities_check", "")
	requireReaderSetError(t, "session", sessionErr, "23514", "device_sessions_reader_capabilities_check", "")
}

func requireReaderSetError(t *testing.T, action string, err error, code, constraint, column string) {
	t.Helper()
	var postgres *pgconn.PgError
	if !errors.As(err, &postgres) || postgres.Code != code ||
		(constraint != "" && postgres.ConstraintName != constraint) || (column != "" && postgres.ColumnName != column) {
		t.Errorf("%s: want SQLSTATE %s constraint=%q column=%q; got %v", action, code, constraint, column, err)
	}
}

func (f persistedReaderSetFixture) evidence(t *testing.T) string {
	t.Helper()
	var evidence string
	if err := f.app.QueryRow(t.Context(), `SELECT string_agg(c.xmin::text || to_jsonb(c)::text || s.xmin::text || to_jsonb(s)::text, '|' ORDER BY c.id) FROM device_authentication_challenges c JOIN device_sessions s ON s.authentication_challenge_id=c.id`).Scan(&evidence); err != nil {
		t.Fatal(err)
	}
	return evidence
}

package retention

import (
	"crypto/sha256"
	"encoding/base64"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/pgconv"
	"github.com/m7kni/brewmdm-control-plane/internal/store/retentiondb"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

// Check the released public byte fixture before binding its one variable
// coordinate to the test database. No codec, signature or MDM authority here.
func readerChallenge(t *testing.T, h *testdb.Harness, claim, occurrence uuid.UUID) uuid.UUID {
	t.Helper()
	decode := func(value string) []byte {
		raw, err := base64.RawURLEncoding.Strict().DecodeString(value)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	const raw = `{"authenticationGeneration":"66778899-aabb-4cdd-8eff-001122334455","claimId":"44556677-8899-4abb-8cdd-eeff00112233","deviceId":"22334455-6677-8899-aabb-ccddeeff0011","enrolmentId":"55667788-99aa-4bcc-8dee-ff0011223344","homebrewPrefix":"/opt/homebrew","instanceId":"00112233-4455-6677-8899-aabbccddeeff","keyId":"33445566-7788-99aa-bbcc-ddeeff001122","platform":"macos","schemaId":"urn:brewmdm:protocol:device-enrollment-reader-pair-proposal:v1"}`
	vector := sha256.Sum256([]byte(raw))
	if base64.RawURLEncoding.EncodeToString(vector[:]) != "BxW_J0PGBtT-hy2t3MLxWCE-JKGObC7sIbvEd3OTzQA" {
		t.Fatal("paired proposal fixture drift")
	}
	var instance string
	if err := h.ApplicationPool().QueryRow(t.Context(), `SELECT instance_id::text FROM brewmdm_instance_identity`).Scan(&instance); err != nil {
		t.Fatal(err)
	}
	body := sha256.Sum256([]byte(strings.Replace(raw, "00112233-4455-6677-8899-aabbccddeeff", instance, 1)))
	id := uuid.MustParse("11223344-5566-7788-99aa-bbccddeeff00")
	readerWrite(t, h.MigrationPool(), `INSERT INTO device_authentication_challenges
		(id,device_id,key_id,challenge_digest,body_digest,platform,homebrew_prefix,purpose,status,
		issued_at,expires_at,proposal_kind,reader_occurrence_id)
		SELECT $2,reserved_device_id,reserved_key_id,sha256($3::bytea),$4,'macos','/opt/homebrew',
		'claim-consumption','pending',now(),now()+interval '5 seconds','reader-pair-v1',$5
		FROM device_enrollment_claims WHERE id=$1`, claim, id,
		decode("AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"),
		body[:], occurrence)
	return id
}

const readerAssociation = `INSERT INTO device_reader_associations
	(instance_id,device_id,key_id,claim_id,challenge_id,occurrence_id,enrolment_id,authentication_generation)
	SELECT (reader_stage).instance_id,reserved_device_id,reserved_key_id,id,$2,(reader_stage).occurrence_id,
	(reader_stage).enrolment_id,(reader_stage).authentication_generation FROM device_enrollment_claims WHERE id=$1`

func readerReceiptRows(t *testing.T, tx pgx.Tx, id, challenge uuid.UUID) {
	t.Helper()
	readerWrite(t, tx, `INSERT INTO managed_endpoints
		(id,name,endpoint_update_variant,status,enrollment_approving_owner_user_id,created_at,platform,homebrew_prefix)
		SELECT c.reserved_device_id,c.proposed_name,'test','active',a.owner_user_id,now(),'macos','/opt/homebrew'
		FROM device_enrollment_claims c JOIN device_enrollment_approvals a ON a.claim_id=c.id WHERE c.id=$1`, id)
	readerWrite(t, tx, `INSERT INTO device_keys(id,device_id,generation,public_key,status,created_at)
		SELECT reserved_key_id,reserved_device_id,1,public_key,'active',now() FROM device_enrollment_claims WHERE id=$1`, id)
	readerWrite(t, tx, `INSERT INTO device_sessions
		(id,device_id,key_id,authentication_challenge_id,token_digest,status,created_at,last_seen_at,idle_expires_at,absolute_expires_at)
		SELECT gen_random_uuid(),reserved_device_id,reserved_key_id,$2,sha256(uuid_send(gen_random_uuid())),
		'active',now(),now(),now()+interval '1 hour',now()+interval '2 hours' FROM device_enrollment_claims WHERE id=$1`, id, challenge)
	readerWrite(t, tx, `INSERT INTO device_authority_receipts
		(idempotency_digest,operation,claim_id,device_id,key_id,session_id,device_authority_version,
		expected_policy_key_epoch,request_fingerprint,receipt,created_at)
		SELECT sha256(uuid_send(gen_random_uuid())),'claim-consumption',$1,device_id,key_id,id,1,3,
		sha256(uuid_send(gen_random_uuid())),'{}',now() FROM device_sessions WHERE authentication_challenge_id=$2`, id, challenge)
}

func TestReaderAssociationRejectsEquivalentRestaging(t *testing.T) {
	t.Parallel()
	h := startTransientRetentionSchema(t)
	owner := h.MigrationPool()
	id, first, next := readerClaim(t, h), uuid.New(), uuid.New()
	readerWrite(t, owner, readerStage, id, first, nil)
	challenge := readerChallenge(t, h, id, first)
	readerRefused(t, owner, "23514", `UPDATE device_authentication_challenges SET body_digest=sha256(body_digest) WHERE id=$1`, challenge)
	readerWrite(t, owner, `UPDATE device_enrollment_claims SET reader_stage.occurrence_id=$2 WHERE id=$1`, id, next)
	readerRefused(t, owner, "23514", `UPDATE device_authentication_challenges SET reader_occurrence_id=$2 WHERE id=$1`, challenge, next)
	tx, err := owner.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(t.Context()) }()
	readerReceiptRows(t, tx, id, challenge)
	readerRefused(t, tx, "23514", readerAssociation, id, challenge)
}

func TestReaderAssociationAtomicConsumptionAndPermanentRedaction(t *testing.T) {
	t.Parallel()
	h := startTransientRetentionSchema(t)
	ctx := t.Context()
	owner := h.MigrationPool()
	id, occurrence := readerClaim(t, h), uuid.New()
	readerWrite(t, owner, readerStage, id, occurrence, nil)
	challenge := readerChallenge(t, h, id, occurrence)
	readerRefused(t, owner, "23514", readerAssociation, id, challenge)
	for _, finish := range []bool{false, true} {
		tx, err := owner.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = tx.Rollback(t.Context()) })
		readerReceiptRows(t, tx, id, challenge)
		readerWrite(t, tx, readerAssociation, id, challenge)
		// No later statement gets a window to replace or withdraw the stage
		// between association admission and the guarded claim consumption.
		var consumed bool
		if err := tx.QueryRow(ctx, `SELECT status='consumed' AND consumed_at=now()
			AND reader_stage IS NOT DISTINCT FROM NULL FROM device_enrollment_claims WHERE id=$1`, id).Scan(&consumed); err != nil || !consumed {
			t.Fatalf("paired insert did not consume its exact selection: %v", err)
		}
		if tag, err := tx.Exec(ctx, readerStage, id, uuid.New(), occurrence); err != nil || tag.RowsAffected() != 0 {
			t.Fatalf("post-admission replacement: %v, %v", tag, err)
		}
		if tag, err := tx.Exec(ctx, `UPDATE device_enrollment_claims SET reader_stage=NULL
			WHERE id=$1 AND (reader_stage).occurrence_id=$2`, id, occurrence); err != nil || tag.RowsAffected() != 0 {
			t.Fatalf("post-admission withdrawal: %v, %v", tag, err)
		}
		if !finish {
			readerRefused(t, tx, "23514", `SET CONSTRAINTS device_reader_consumption_commit IMMEDIATE`)
			if err := tx.Rollback(ctx); err != nil {
				t.Fatal(err)
			}
			readerState(t, h, id, "approved", &occurrence, 1)
			continue
		}
		readerWrite(t, tx, `UPDATE device_authentication_challenges SET status='consumed',consumed_at=now() WHERE id=$1`, challenge)
		if err := tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
	}
	readerState(t, h, id, "consumed", nil, 1)
	readerRefused(t, owner, "23514", `DELETE FROM device_reader_associations`)
	readerRefused(t, owner, "23514", `UPDATE device_reader_occurrences SET id=gen_random_uuid()`)

	// Use the database's actual expiry, without changing the immutable pin or
	// widening the retention predicate. Wait once, bounded by the fixture TTL.
	var delay float64
	if err := owner.QueryRow(ctx, `SELECT extract(epoch FROM expires_at-clock_timestamp())::float8
		FROM device_authentication_challenges WHERE id=$1`, challenge).Scan(&delay); err != nil || delay > 5 {
		t.Fatalf("challenge expiry: %v, %v", delay, err)
	}
	select {
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	case <-time.After(time.Duration(delay*float64(time.Second)) + time.Millisecond):
	}
	var cutoff time.Time
	if err := owner.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&cutoff); err != nil {
		t.Fatal(err)
	}
	var consumedAt time.Time
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT consumed_at FROM device_authentication_challenges WHERE id=$1`, challenge).Scan(&consumedAt); err != nil {
		t.Fatal(err)
	}
	const redact = `UPDATE device_authentication_challenges SET status='expired',consumed_at=$2,
		challenge_digest=sha256(convert_to('brewmdm.retention.device-authentication-challenge.v1:'||id::text,'UTF8')),
		body_digest=sha256(convert_to('brewmdm.retention.device-authentication-body.v1:'||id::text,'UTF8')) WHERE id=$1`
	readerRefused(t, h.ApplicationPool(), "23514", redact, challenge, nil)
	readerRefused(t, h.ApplicationPool(), "23514", redact, challenge, consumedAt.Add(time.Microsecond))
	n, err := retentiondb.New(h.ApplicationPool()).TombstoneExpiredReferencedDeviceAuthenticationChallenges(ctx,
		retentiondb.TombstoneExpiredReferencedDeviceAuthenticationChallengesParams{CutoffAt: pgconv.Timestamptz(cutoff.UTC()), BatchSize: 1})
	if err != nil || n != 1 {
		t.Fatalf("challenge redaction: %d, %v", n, err)
	}
	readerRefused(t, owner, "23514", `UPDATE device_authentication_challenges SET status='pending' WHERE id=$1`, challenge)
	var redacted bool
	if err := owner.QueryRow(ctx, `SELECT status='expired' AND consumed_at=$2 AND body_digest=sha256(convert_to(
		'brewmdm.retention.device-authentication-body.v1:'||id::text,'UTF8'))
		AND challenge_digest=sha256(convert_to('brewmdm.retention.device-authentication-challenge.v1:'||id::text,'UTF8'))
		FROM device_authentication_challenges WHERE id=$1`, challenge, consumedAt).Scan(&redacted); err != nil || !redacted {
		t.Fatalf("original pin retained: %v", err)
	}
	readerWrite(t, owner, `UPDATE managed_endpoints SET status='revoked',revoked_at=now() WHERE id=(
		SELECT device_id FROM device_reader_associations WHERE claim_id=$1)`, id)
	readerWrite(t, h.ApplicationPool(), `SELECT erase_revoked_device($1)`, uuid.MustParse("22334455-6677-8899-aabb-ccddeeff0011"))
	var persists bool
	if err := owner.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM device_reader_associations WHERE occurrence_id=$1)
		AND NOT EXISTS(SELECT 1 FROM device_enrollment_claims WHERE id=$2)
		AND NOT EXISTS(SELECT 1 FROM device_authentication_challenges WHERE id=$3)`, occurrence, id, challenge).Scan(&persists); err != nil || !persists {
		t.Fatalf("erasure changed permanent association or retained transient state: %v", err)
	}
}

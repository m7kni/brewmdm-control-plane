package ade

import (
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func onboardingFixtureDebitKey(t *testing.T, f *onboardFixture, session string) string {
	t.Helper()
	var keyID string
	if err := f.h.ApplicationPool().QueryRow(t.Context(), `SELECT (
		SELECT validate_key_id::text FROM mdm_ade_onboarding_attempts
		WHERE attempt_kind='validate' AND session_id=$1
	)`, session).Scan(&keyID); err != nil {
		t.Fatal("expected exactly one committed keyed debit for the original session", err)
	}
	return keyID
}

// Keep the current-schema identity intact. As in the existing unusable-key
// witness, change just its synthetic ciphertext, not the shared wrapping key.
func makePriorOnboardingKeyUnusable(t *testing.T, f *onboardFixture, session, candidateID, tokenID string) func() {
	t.Helper()
	keyID := onboardingFixtureDebitKey(t, f, session)
	readOriginal := func() [4]string {
		t.Helper()
		var rows [4]string
		err := f.h.ApplicationPool().QueryRow(t.Context(), `SELECT
			to_jsonb(t)::text, to_jsonb(c)::text, to_jsonb(r)::text,
			(SELECT to_jsonb(d)::text FROM mdm_ade_onboarding_attempts d WHERE d.validate_key_id=$3)
			FROM mdm_ade_token_custody t
			JOIN mdm_ade_onboarding_candidates c ON c.candidate_id=$2
			JOIN mdm_ade_onboarding_records r ON r.intent_id=c.intent_id AND r.record_kind='terminal'
			WHERE t.custody_id=$1`, tokenID, candidateID, keyID).Scan(&rows[0], &rows[1], &rows[2], &rows[3])
		if err != nil {
			t.Fatal("read exact original token, candidate, completion receipt and single debit", err)
		}
		return rows
	}
	before := readOriginal()
	updated, err := f.h.MigrationPool().Exec(t.Context(), `UPDATE mdm_ade_onboarding_key_custody SET ciphertext=decode('01','hex') WHERE key_id=$1`, keyID)
	if err != nil || updated.RowsAffected() != 1 {
		t.Fatal("could not make exactly the original fixture key unusable", err)
	}
	return func() {
		t.Helper()
		after := readOriginal()
		for i, name := range [...]string{"token", "candidate", "completion receipt", "debit"} {
			if after[i] != before[i] {
				t.Errorf("rotation changed the original %s row", name)
			}
		}
	}
}

func startUnusableKeyRotation(t *testing.T, f *onboardFixture) OnboardingStartResult {
	t.Helper()
	missing, unusable, ack := "key-missing", "key-unusable", true
	count, calls := custodyCount(t, f), f.calls
	if _, err := f.service.Start(t.Context(), f.owner, OnboardingStartRequest{"rotate-key", &missing, &ack}, uuid.NewString()); !errors.Is(err, ErrOnboardingAcknowledgment) {
		t.Fatal("retained unusable key must refuse a missing-key acknowledgement", err)
	}
	if custodyCount(t, f) != count || f.calls != calls {
		t.Fatal("mismatched acknowledgement wrote custody or called provider")
	}
	rotation, err := f.service.Start(t.Context(), f.owner, OnboardingStartRequest{"rotate-key", &unusable, &ack}, uuid.NewString())
	if err != nil || rotation.PriorKeyIncident == nil || *rotation.PriorKeyIncident != unusable {
		t.Fatal("rotation did not report key-unusable", err)
	}
	return rotation
}

func TestADEOnboardingDebitRefusesReferencedKeyDelete(t *testing.T) {
	f := newOnboardFixture(t)
	start := startInitial(t, f)
	_, upload := validatedCandidate(t, f, start, time.Now().UTC().Add(time.Hour))
	defer clear(upload)
	keyID := onboardingFixtureDebitKey(t, f, start.SessionID)
	_, err := f.h.MigrationPool().Exec(t.Context(), `DELETE FROM mdm_ade_onboarding_key_custody WHERE key_id=$1`, keyID)
	var rejected *pgconn.PgError
	if !errors.As(err, &rejected) || rejected.Code != "23001" || rejected.ConstraintName != "mdm_ade_onboarding_attempts_validate_key_id_fkey" {
		t.Fatal("expected the debit foreign key to refuse the referenced key delete with ON DELETE RESTRICT (SQLSTATE 23001)", err)
	}
	if onboardingFixtureDebitKey(t, f, start.SessionID) != keyID {
		t.Fatal("refused delete changed the debit identity")
	}
}

func TestADEOnboardingLegacyMissingKeyIncident(t *testing.T) {
	current, err := dbschema.Source()
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	h := testdb.StartEmpty(t)
	if err := appschema.Apply(ctx, h.MigrationPool(), onboardingSchema206(t, current)); err != nil {
		t.Fatal("apply historical ADE schema", err)
	}
	f := newOnboardFixtureWithHarness(t, h)
	pool := h.ApplicationPool()

	// Seed the pending ceremony and its unkeyed Validate on the immutable
	// pre-207 schema. Current service authority requires the migrated schema.
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	startID := uuid.NewString()
	intent := seedLegacyOnboardingIntent(t, tx, f.manager, startID)
	verifiedAt, err := storeDatabaseInstant(ctx, tx)
	if err != nil {
		t.Fatal(err)
	}
	expiry := verifiedAt.Add(time.Hour)
	raw := constructedADEToken(t, expiry)
	defer clear(raw)
	p := onboardingCandidate{
		Version: 1, CandidateID: uuid.NewString(), InstanceID: intent.InstanceID,
		SessionID: intent.SessionID, IntentID: intent.RecordID, KeyID: intent.KeyID,
		CertificateDigest: intent.CertificateDigest, UploadDigest: digest([]byte("legacy synthetic upload")),
		Token: raw, Account: onboardingAccount(f.account), ExpiresAt: expiry, VerifiedAt: verifiedAt,
		Deadline:        verifiedAt.Add(time.Duration(f.service.limits.CandidateSeconds) * time.Second),
		OperationDigest: operationDigest("validate", uuid.NewString()),
	}
	attemptID := uuid.NewString()
	if _, err = tx.Exec(ctx, `INSERT INTO mdm_ade_onboarding_attempts(attempt_id,attempt_kind,session_id) VALUES($1,'validate',$2)`, attemptID, intent.SessionID); err != nil {
		t.Fatal(err)
	}
	if err = insertOnboardingCandidate(ctx, tx, f.manager, p); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if err = appschema.Apply(ctx, h.MigrationPool(), current); err != nil {
		t.Fatal("migrate legacy ADE evidence to the current schema", err)
	}
	f.owner = newOnboardFixtureOwner(t, h)
	start, err := f.service.Start(ctx, f.owner, OnboardingStartRequest{Mode: "initial"}, startID)
	if err != nil || start.SessionID != intent.SessionID {
		t.Fatal("current Start did not replay the migrated legacy intent", err)
	}
	activatePreview(t, f, start, OnboardingPreview{CandidateID: p.CandidateID, ServerUUID: f.account.ServerUUID}, uuid.NewString())
	coords, err := f.service.custody.Coordinates(ctx)
	if err != nil {
		t.Fatal(err)
	}
	token, err := f.service.custody.Load(ctx, coords)
	token.Clear()
	if err != nil {
		t.Fatal("legacy history did not authenticate before key loss", err)
	}
	callsBeforeKeyLoss := f.calls
	if callsBeforeKeyLoss == 0 {
		t.Fatal("legacy activation did not verify its account through the provider fixture")
	}
	deleted, err := f.h.MigrationPool().Exec(ctx, `DELETE FROM mdm_ade_onboarding_key_custody WHERE key_id=$1`, intent.KeyID)
	if err != nil || deleted.RowsAffected() != 1 {
		t.Fatal("legacy control did not remove exactly one key", err)
	}
	token, err = f.service.custody.Load(ctx, coords)
	token.Clear()
	if !errors.Is(err, ErrCustodyUnavailable) {
		t.Fatal("strict reader admitted a literal missing key", err)
	}
	missing, ack := "key-missing", true
	rotation, err := f.service.Start(ctx, f.owner, OnboardingStartRequest{"rotate-key", &missing, &ack}, uuid.NewString())
	if err != nil || rotation.PriorKeyIncident == nil || *rotation.PriorKeyIncident != missing {
		t.Fatal("legacy rotation did not report key-missing", err)
	}
	if f.calls != callsBeforeKeyLoss {
		t.Fatal("legacy key loss or rotation contacted the provider fixture")
	}
	var retained bool
	if err = pool.QueryRow(ctx, `SELECT EXISTS(SELECT FROM mdm_ade_onboarding_attempts
		WHERE attempt_id=$1 AND attempt_kind='validate' AND session_id=$2)`, attemptID, start.SessionID).Scan(&retained); err != nil || !retained {
		t.Fatal("legacy rotation did not retain the original validation debit", err)
	}
}

func seedLegacyOnboardingIntent(t *testing.T, tx pgx.Tx, envelope OnboardingEnvelope, startID string) onboardingIntent {
	t.Helper()
	ctx := t.Context()
	repo, err := newOnboardingRepository(ctx, tx, envelope)
	if err != nil {
		t.Fatal(err)
	}
	createdAt, err := storeDatabaseInstant(ctx, tx)
	if err != nil {
		t.Fatal(err)
	}
	key, err := generateOnboardingKey(repo.instance, uuid.NewString(), createdAt)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(key.PrivateKey)
	keyRaw, err := marshalOnboarding(key)
	if err != nil {
		t.Fatal(err)
	}
	sealedKey, err := envelope.SealADEOnboardingKey(ctx, key.KeyID, keyRaw)
	clear(keyRaw)
	if err != nil {
		t.Fatal(err)
	}
	intent := onboardingIntent{
		Version: 1, RecordID: uuid.NewString(), InstanceID: repo.instance, Kind: "intent",
		SessionID: uuid.NewString(), Mode: "initial", KeyID: key.KeyID, CertificateDigest: key.CertificateDigest,
		CreatedAt: createdAt, OperationDigest: operationDigest("start", startID),
	}
	intentRaw, err := marshalOnboarding(intent)
	if err != nil {
		t.Fatal(err)
	}
	sealedIntent, err := envelope.SealADEOnboardingState(ctx, intent.RecordID, intentRaw)
	clear(intentRaw)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = tx.Exec(ctx, `INSERT INTO mdm_ade_onboarding_key_custody(key_id,dek_generation,aad_version,nonce,ciphertext,tag,created_at)
		VALUES($1,$2,$3,$4,$5,$6,$7)`, key.KeyID, sealedKey.DEKGeneration, sealedKey.AADVersion, sealedKey.Nonce, sealedKey.Ciphertext, sealedKey.Tag, adeExpiryDatabaseProjection(key.CreatedAt)); err != nil {
		t.Fatal("seed legacy ADE key", err)
	}
	if _, err = tx.Exec(ctx, `INSERT INTO mdm_ade_onboarding_records(record_id,record_kind,intent_id,operation_digest,dek_generation,aad_version,nonce,ciphertext,tag)
		VALUES($1,'intent',$1,$2,$3,$4,$5,$6,$7)`, intent.RecordID, intent.OperationDigest, sealedIntent.DEKGeneration, sealedIntent.AADVersion, sealedIntent.Nonce, sealedIntent.Ciphertext, sealedIntent.Tag); err != nil {
		t.Fatal("seed legacy ADE intent", err)
	}
	if _, err = tx.Exec(ctx, `INSERT INTO mdm_ade_onboarding_head(singleton,intent_id) VALUES(true,$1)`, intent.RecordID); err != nil {
		t.Fatal(err)
	}
	if _, err = tx.Exec(ctx, `INSERT INTO mdm_ade_onboarding_attempts(attempt_kind) VALUES('start')`); err != nil {
		t.Fatal(err)
	}
	return intent
}

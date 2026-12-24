package retention

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"math/big"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-protocol/go/enrollmentcommitment"
)

// Join the released paired codec and the endpoint verifier to an independently
// pinned database challenge. Staging and receipt insertion are synthetic. Only
// the fixture owner can perform them, and neither proves a profile installation.
func TestReaderPairedCommitmentMatchesStoredChallenge(t *testing.T) {
	t.Parallel()
	h := startTransientRetentionSchema(t)
	ctx := t.Context()
	owner := h.MigrationPool()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	public, err := key.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	id, occurrence := readerClaim(t, h), uuid.New()
	readerWrite(t, owner, `UPDATE device_enrollment_claims SET public_key=$2, key_fingerprint=sha256($2::bytea) WHERE id=$1`, id, public)
	readerWrite(t, owner, readerStage, id, occurrence, nil)
	challenge := readerChallenge(t, h, id, occurrence)
	tx, err := owner.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var p enrollmentcommitment.ReaderPairProposal
	var expected endpoint.EnrollmentCommitmentExpectation
	var issued, expires time.Time
	var storedKey, nonceDigest, pinned []byte
	err = tx.QueryRow(ctx, `SELECT (c.reader_stage).instance_id::text, c.id::text, c.reserved_device_id::text,
        c.reserved_key_id::text, (c.reader_stage).enrolment_id::text, (c.reader_stage).authentication_generation::text,
        c.public_key, c.proposed_device_authority_version, h.challenge_digest, h.body_digest, h.issued_at, h.expires_at,
        h.platform, h.homebrew_prefix
        FROM device_enrollment_claims c JOIN device_authentication_challenges h
        ON h.device_id=c.reserved_device_id AND h.key_id=c.reserved_key_id
        AND h.reader_occurrence_id=(c.reader_stage).occurrence_id
        WHERE c.id=$1 AND h.id=$2 AND h.proposal_kind='reader-pair-v1' AND h.status='pending'
        AND h.expires_at>clock_timestamp() AND cardinality(h.reader_capabilities)=0 FOR UPDATE OF c,h`, id, challenge).Scan(
		&p.InstanceID, &p.ClaimID, &p.DeviceID, &p.KeyID, &p.EnrolmentID, &p.AuthenticationGeneration,
		&storedKey, &expected.Commitment.DeviceAuthorityVersion, &nonceDigest, &pinned, &issued, &expires, &expected.Platform, &expected.HomebrewPrefix)
	if err != nil {
		t.Fatal(err)
	}
	epoch := int64(3)
	expected.Commitment.ExpectedPolicyKeyEpoch = &epoch
	expected.InstanceID, expected.DeviceID, expected.KeyID = p.InstanceID, p.DeviceID, p.KeyID
	expected.PublicKey, expected.ChallengeDigest, expected.BodyDigest = storedKey, nonceDigest, pinned
	expected.ChallengeID = challenge.String()
	expected.IssuedAtUnix, expected.ExpiresAtUnix = issued.Unix(), expires.Unix()
	expected.Method, expected.Route = enrollmentcommitment.DeviceEnrollmentCommitmentV1Method, enrollmentcommitment.DeviceEnrollmentCommitmentV1RegisteredRoute

	raw, err := enrollmentcommitment.EncodePairedProposal(p)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := enrollmentcommitment.DecodePlatformPrefixProposal(raw); err == nil {
		t.Fatal("ordinary proposal decoder accepted a paired selection")
	}
	body, err := enrollmentcommitment.PairedProposalDigest(raw)
	if err != nil {
		t.Fatal(err)
	}
	wireEpoch := uint64(3)
	envelope := enrollmentcommitment.SignedEnvelope{
		ProtocolVersion: uint8(enrollmentcommitment.DeviceEnrollmentCommitmentV1ProtocolVersion),
		ProofKind:       enrollmentcommitment.DeviceEnrollmentCommitmentV1ProofKind,
		Challenge:       "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8", ChallengeID: challenge.String(),
		InstanceID: p.InstanceID, DeviceID: p.DeviceID, KeyID: p.KeyID, DeviceAuthorityVersion: 1, ExpectedPolicyKeyEpoch: &wireEpoch,
		Method: expected.Method, RegisteredRoute: expected.Route, Platform: "macos", HomebrewPrefix: "/opt/homebrew",
		IssuedAt:   uint64(issued.Unix()),  // #nosec G115 -- live synthetic challenge issued by the current database clock.
		ExpiresAt:  uint64(expires.Unix()), // #nosec G115 -- challenge expiry follows the current database clock.
		BodyDigest: body,
	}
	if err := enrollmentcommitment.MatchPairedCommitment(raw, envelope, p); err != nil {
		t.Fatal(err)
	}
	stale := p
	stale.AuthenticationGeneration = uuid.NewString()
	if err := enrollmentcommitment.MatchPairedCommitment(raw, envelope, stale); err == nil {
		t.Fatal("accepted an obsolete authentication generation")
	}
	ordinary := envelope
	ordinary.BodyDigest = "q8uxBQpT0EYXq4NsnTLuJzGlWEp6sBLfD0yf3xu2VL8"
	submission := signedReaderSubmission(t, key, ordinary)
	submission.BodyDigest = body
	if err := endpoint.VerifyLockedEnrollmentCommitment(ctx, endpoint.NewEnrollmentCommitmentVerifier(submission), expected); !errors.Is(err, endpoint.ErrProofRejected) {
		t.Fatalf("ordinary signature accepted on paired digest: %v", err)
	}
	submission = signedReaderSubmission(t, key, envelope)
	if err := endpoint.VerifyLockedEnrollmentCommitment(ctx, endpoint.NewEnrollmentCommitmentVerifier(submission), expected); err != nil {
		t.Fatal(err)
	}
	readerReceiptRows(t, tx, id, challenge)
	readerWrite(t, tx, readerAssociation, id, challenge)
	readerWrite(t, tx, `UPDATE device_authentication_challenges SET status='consumed',consumed_at=now() WHERE id=$1`, challenge)
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	readerState(t, h, id, "consumed", nil, 1)
}

func signedReaderSubmission(t *testing.T, key *ecdsa.PrivateKey, envelope enrollmentcommitment.SignedEnvelope) enrollmentcommitment.Submission {
	t.Helper()
	signed, err := enrollmentcommitment.BuildSignedBytes(envelope)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(signed)
	r, s, err := ecdsa.Sign(rand.Reader, key, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	if s.Cmp(new(big.Int).Rsh(new(big.Int).Set(key.Params().N), 1)) > 0 {
		s.Sub(key.Params().N, s)
	}
	signature := make([]byte, enrollmentcommitment.DeviceEnrollmentCommitmentV1SignatureBytes)
	width := len(signature) / 2
	r.FillBytes(signature[:width])
	s.FillBytes(signature[width:])
	return enrollmentcommitment.Submission{
		MessageType: "enrollment-commitment-submission", ProtocolVersion: envelope.ProtocolVersion,
		Challenge: envelope.Challenge, ChallengeID: envelope.ChallengeID, DeviceID: envelope.DeviceID, KeyID: envelope.KeyID,
		DeviceAuthorityVersion: envelope.DeviceAuthorityVersion, ExpectedPolicyKeyEpoch: envelope.ExpectedPolicyKeyEpoch,
		Platform: envelope.Platform, HomebrewPrefix: envelope.HomebrewPrefix, BodyDigest: envelope.BodyDigest,
		Signature: base64.RawURLEncoding.EncodeToString(signature),
	}
}

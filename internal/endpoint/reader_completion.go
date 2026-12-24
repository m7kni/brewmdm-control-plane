package endpoint

import (
	"bytes"
	"context"
	"crypto/sha256"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/setupbinding"
	"github.com/m7kni/brewmdm-protocol/go/enrollmentcommitment"
)

// Read the locked receipt, not just a live pin. A withdrawn or stale pin must
// never downgrade to ordinary consumption. Earlier claim schemas have no pin.
func hasReaderConfirmation(ctx context.Context, tx pgx.Tx, claim pgtype.UUID) (bool, error) {
	var paired bool
	err := tx.QueryRow(ctx, `SELECT to_jsonb(a)->>'reader_occurrence_id' IS NOT NULL FROM device_enrollment_approvals a WHERE claim_id=$1`, claim).Scan(&paired)
	return paired, err
}

// The new endpoint, claim, challenge and approval are locked. Reconstruct the
// only permitted proposal from the stored selection, not the submission. The
// signature verifier has already checked the challenge's exact body digest.
func activateReaderPair(ctx context.Context, tx pgx.Tx, l lockedClaimConsumptionProof, verifier EnrollmentCommitmentVerifier) error {
	if _, ok := verifier.(*EnrollmentCommitmentV1Verifier); !ok {
		return ErrClaimUnavailable
	}
	var channel string
	var occurrence, receipt uuid.UUID
	p := enrollmentcommitment.ReaderPairProposal{InstanceID: uuid.UUID(l.InstanceID.Bytes).String(), ClaimID: uuid.UUID(l.ID.Bytes).String(), DeviceID: uuid.UUID(l.ReservedDeviceID.Bytes).String(), KeyID: uuid.UUID(l.ReservedKeyID.Bytes).String()}
	if err := tx.QueryRow(ctx, `WITH selection AS MATERIALIZED (SELECT reader_pair_pin($1,$2) AS pin)
 SELECT (pin).occurrence_id,(pin).approval_receipt_id,(pin).enrolment_id::text,(pin).authentication_generation::text,e.device_channel_id
 FROM selection JOIN mdm_enrolments e ON e.id=(pin).enrolment_id JOIN managed_endpoints m ON m.id=$3 FOR UPDATE OF m`, l.ID, l.ChallengeID, l.ReservedDeviceID).Scan(&occurrence, &receipt, &p.EnrolmentID, &p.AuthenticationGeneration, &channel); err != nil {
		return err
	}
	raw, err := enrollmentcommitment.EncodePairedProposal(p)
	digest := sha256.Sum256(raw)
	if err != nil || !bytes.Equal(digest[:], l.BodyDigest) || l.Platform != "macos" || l.HomebrewPrefix != "/opt/homebrew" {
		return ErrClaimUnavailable
	}
	if ok, err := mdm.TryLockDeviceChannel(ctx, tx, channel); err != nil {
		return err
	} else if !ok {
		return errDeviceChannelBusy
	}
	// An approved pairing takes precedence over an automatic suggestion.
	tag, err := tx.Exec(ctx, `WITH evidence AS (SELECT jsonb_build_object('readerOccurrenceId',$3::uuid) AS value)
 INSERT INTO mdm_agent_device_correlations AS old(id,device_channel_id,agent_device_id,status,confidence,evidence,evidence_digest,evaluated_at)
 SELECT gen_random_uuid(),$1,$2,'verified','verified',value,sha256(convert_to(value::text,'UTF8')),clock_timestamp() FROM evidence
 ON CONFLICT(device_channel_id) DO UPDATE SET agent_device_id=excluded.agent_device_id,status='verified',confidence='verified',evidence=excluded.evidence,evidence_digest=excluded.evidence_digest,evaluated_at=excluded.evaluated_at
 WHERE old.status<>'verified'`, channel, l.ReservedDeviceID, occurrence)
	if err != nil || tag.RowsAffected() != 1 {
		return readerPairFailure(err)
	}
	b, state, err := setupbinding.Probe(ctx, tx, l.ReservedDeviceID)
	if err != nil {
		return err
	}
	if state == setupbinding.Busy {
		return errDeviceChannelBusy
	}
	if state != setupbinding.Eligible || uuid.UUID(b.Enrolment.Bytes).String() != p.EnrolmentID || uuid.UUID(b.Generation.Bytes).String() != p.AuthenticationGeneration {
		return ErrClaimUnavailable
	}
	if _, err := tx.Exec(ctx, `SELECT complete_reader_pair($1,$2,reader_pair_pin($1,$2))`, l.ID, l.ChallengeID); err != nil {
		return err
	}
	var matches bool
	if err := tx.QueryRow(ctx, `SELECT reader_pair_matches($1,$2,$3)`, l.ReservedDeviceID, b.Enrolment, b.Generation).Scan(&matches); err != nil || !matches {
		return readerPairFailure(err)
	}
	_, err = tx.Exec(ctx, `INSERT INTO audit_events(event_type,actor_device_id,subject_id,occurred_at,data)
 VALUES('device.reader-pair.activated',$1,$2,clock_timestamp(),jsonb_build_object('schemaVersion',1,'occurrenceId',$3::uuid,'approvalReceiptId',$4::uuid,'deviceId',$1::uuid,'enrolmentId',$5::uuid,'authenticationGeneration',$6::uuid,'challengeId',$7::uuid))`, l.ReservedDeviceID, l.ID, occurrence, receipt, b.Enrolment, b.Generation, l.ChallengeID)
	return err
}

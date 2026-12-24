package endpoint

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-protocol/go/enrollmentcommitment"
)

// ErrReaderSelectionRefused never permits a retry as ordinary enrolment.
var ErrReaderSelectionRefused = errors.New("interactive reader selection unavailable")

// ReaderSelection returns nil without error only for an explicitly approved,
// ordinary interactive claim. In particular an absent live pin is not evidence
// that the Owner never made a selection. No challenge is issued by this read.
func (service *ClaimConsumptionChallengeService) ReaderSelection(ctx context.Context, id string, secret ClaimSecretDigest) (*enrollmentcommitment.ReaderSelection, error) {
	claim, err := parseUUID(id)
	if err != nil || len(secret) == 0 {
		return nil, ErrClaimUnavailable
	}
	if service == nil || service.pool == nil {
		return nil, ErrReaderSelectionRefused
	}
	var result *enrollmentcommitment.ReaderSelection
	err = store.WithTx(ctx, service.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		var approved bool
		err := tx.QueryRow(ctx, `SELECT status='approved' AND key_possession_verified_at IS NOT NULL AND consumed_at IS NULL
 FROM device_enrollment_claims WHERE id=$1 AND secret_digest=$2 FOR UPDATE`, claim, secret).Scan(&approved)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrClaimUnavailable
		}
		if err != nil || !approved || verifyAbsentPreauthorizedClaimMapping(ctx, tx, claim) != nil {
			return ErrReaderSelectionRefused
		}
		var occurrence pgtype.UUID
		if err := tx.QueryRow(ctx, `SELECT reader_occurrence_id FROM device_enrollment_approvals
 WHERE claim_id=$1 AND decision='approved' AND approval_source='interactive' AND reader_withdrawn_at IS NULL FOR UPDATE`, claim).Scan(&occurrence); err != nil {
			return ErrReaderSelectionRefused
		}
		if !occurrence.Valid {
			var live bool
			if err := tx.QueryRow(ctx, `SELECT expires_at>clock_timestamp() FROM device_enrollment_claims WHERE id=$1`, claim).Scan(&live); err != nil || !live {
				return ErrReaderSelectionRefused
			}
			return nil
		}
		// The agent asks again after a refusal here and ends its enrolment on any
		// other failure, so a fault or a busy Mac is a refusal too.
		channel, err := lockPinnedReaderChannel(ctx, tx, claim, occurrence)
		if err != nil {
			return ErrReaderSelectionRefused
		}
		value := enrollmentcommitment.ReaderSelection{SchemaID: enrollmentcommitment.DeviceEnrollmentReaderSelectionV1SchemaID}
		var expiry int64
		err = tx.QueryRow(ctx, `WITH selection AS MATERIALIZED (SELECT reader_pair_pin($1,NULL) AS pin)
 SELECT (pin).instance_id::text,c.id::text,c.reserved_device_id::text,c.reserved_key_id::text,e.id::text,
 (pin).authentication_generation::text,(pin).occurrence_id::text,floor(extract(epoch FROM c.expires_at))::bigint
 FROM selection JOIN device_enrollment_claims c ON c.id=$1 JOIN mdm_enrolments e ON e.id=(pin).enrolment_id
 WHERE (pin).occurrence_id=$2 AND e.device_channel_id=$3 AND date_trunc('second',c.expires_at)>clock_timestamp()
 AND NOT EXISTS(SELECT 1 FROM mdm_agent_device_correlations m WHERE m.device_channel_id=e.device_channel_id AND m.status='verified')`, claim, occurrence, channel).Scan(&value.InstanceID, &value.ClaimID, &value.DeviceID, &value.KeyID, &value.EnrolmentID, &value.AuthenticationGeneration, &value.OccurrenceID, &expiry)
		if err != nil || expiry < 0 {
			return ErrReaderSelectionRefused
		}
		value.ExpiresAt = uint64(expiry)
		result = &value
		return nil
	})
	if err != nil {
		return nil, err
	}
	return result, nil
}

// The first read is only a channel locator. The caller must read the pin again
// after obtaining the channel fence, and hold the claim lock throughout.
func lockPinnedReaderChannel(ctx context.Context, tx pgx.Tx, claim, occurrence pgtype.UUID) (string, error) {
	var channel string
	err := tx.QueryRow(ctx, `WITH selection AS MATERIALIZED (SELECT reader_pair_pin($1,NULL) AS pin)
 SELECT e.device_channel_id FROM selection JOIN mdm_enrolments e ON e.id=(pin).enrolment_id WHERE (pin).occurrence_id=$2`, claim, occurrence).Scan(&channel)
	if err != nil {
		return "", readerPairFailure(err)
	}
	if ok, err := mdm.TryLockDeviceChannel(ctx, tx, channel); err != nil {
		return "", err
	} else if !ok {
		return "", errDeviceChannelBusy
	}
	return channel, nil
}

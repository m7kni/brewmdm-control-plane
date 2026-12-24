package command

import (
	"context"
	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
)

// fileVaultWitness freezes the FileVault custody provenance witness, after the
// locked signer and in-flight queue proof and before ingestion. It returns nil
// unless every condition holds: a verified signer with issued identity
// required; a server-issued, in-flight, Acknowledged SecurityInfo or
// RotateFileVaultKey; and a canonical Mac device enrolment (device channel,
// persisted validation target macos, not User Enrollment). No field of the
// device's result contributes. A nil witness changes nothing about ingestion
// acceptance; it only means no reveal provenance stamp.
func (queue *PostgresQueue) fileVaultWitness(ctx context.Context, tx pgx.Tx, signer *connectSigner, channel string, enrolment pgtype.UUID, requestType, state string, userChannel bool, status string) (*mdmboundary.AuthenticationWitness, error) {
	if signer == nil || !queue.requireIssuedIdentity || userChannel || status != "Acknowledged" || state != string(StateInFlight) ||
		(requestType != "SecurityInfo" && requestType != "RotateFileVaultKey") || !enrolment.Valid || uuid.UUID(enrolment.Bytes) == uuid.Nil || channel == "" {
		return nil, nil
	}
	var canonical bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_enrolment_validation_target WHERE enrolment_id=$1 AND device_channel_id=$2 AND channel='device' AND platform='macos' AND enrolment_type='device' AND enabled AND NOT checked_out)`, enrolment, channel).Scan(&canonical); err != nil {
		return nil, err
	}
	if !canonical {
		return nil, nil
	}
	generation, err := mdmboundary.ReadAuthenticationGeneration(ctx, tx, channel)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if !generation.Valid || uuid.UUID(generation.Bytes) == uuid.Nil {
		return nil, nil
	}
	return &mdmboundary.AuthenticationWitness{DeviceChannelID: channel, EnrolmentID: enrolment, Generation: generation, SignerSHA256: signer.digest}, nil
}

package mdm

import (
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
)

// AuthenticationWitness is private transaction provenance. It must never be
// serialized or logged; NULL enrolment is legitimate before first TokenUpdate.
type AuthenticationWitness struct {
	DeviceChannelID string      `json:"-"`
	EnrolmentID     pgtype.UUID `json:"-"`
	Generation      pgtype.UUID `json:"-"`
	SignerSHA256    [32]byte    `json:"-"`
}

type AuthenticateOutcome struct {
	Witness      AuthenticationWitness `json:"-"`
	KnownChannel bool                  `json:"-"`
}

type DeviceInformationOutcome struct {
	Witness     AuthenticationWitness `json:"-"`
	QueueID     uuid.UUID             `json:"-"`
	CommandID   uuid.UUID             `json:"-"`
	CommandUUID string                `json:"-"`
}

package audit

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
)

const (
	MDMEnrolmentRebindRefused   FoundationEventName = "mdm.enrolment.rebind-refused"
	MDMEnrolmentChannelReleased FoundationEventName = "mdm.enrolment.channel-released"
	MDMEnrolmentFirstHoldEnded  FoundationEventName = "mdm.enrolment.first-hold-ended"
)

// MDMRebindRefusedReason is the only refusal the database admits: a fresh
// identity from another profile lineage asserted a held device channel.
const MDMRebindRefusedReason = "foreign-lineage-held-channel"

// MDMRebindSubjectKind names what a rebind refusal's subject_id identifies.
type MDMRebindSubjectKind string

const (
	// MDMRebindSubjectEnrolment: subject_id is the held device enrolment's id.
	MDMRebindSubjectEnrolment MDMRebindSubjectKind = "enrolment"
	// MDMRebindSubjectDeviceChannel: the channel has no device enrolment yet,
	// and subject_id is the name-based device-channel subject.
	MDMRebindSubjectDeviceChannel MDMRebindSubjectKind = "device-channel"
)

type mdmRebindRefusedEntry struct {
	subject     uuid.UUID
	kind        MDMRebindSubjectKind
	certificate [32]byte
	at          time.Time
}

func (mdmRebindRefusedEntry) auditEntry() {}

// NewMDMEnrolmentRebindRefused records a refused non-ADE Authenticate. The
// subject is the held device enrolment the identity tried to displace
// (kind MDMRebindSubjectEnrolment) or, before the first TokenUpdate creates
// one, the name-based device-channel subject (MDMRebindSubjectDeviceChannel);
// the certificate digest names the refused identity, never its key or
// challenge.
func NewMDMEnrolmentRebindRefused(actor ServerActor, subject uuid.UUID, kind MDMRebindSubjectKind, certificate [32]byte, at time.Time) (Entry, error) {
	if _, ok := actor.(serverActor); !ok {
		return nil, errors.New("audit server actor is invalid")
	}
	e := mdmRebindRefusedEntry{subject: subject, kind: kind, certificate: certificate, at: at}
	if _, err := e.record(); err != nil {
		return nil, err
	}
	return e, nil
}

func (e mdmRebindRefusedEntry) record() (postgresAuditRecord, error) {
	if e.subject == uuid.Nil || (e.kind != MDMRebindSubjectEnrolment && e.kind != MDMRebindSubjectDeviceChannel) || e.certificate == [32]byte{} || !validAuditOccurredAt(e.at) {
		return postgresAuditRecord{}, errors.New("invalid MDM rebind refusal audit")
	}
	data, err := json.Marshal(struct {
		SchemaVersion     int                  `json:"schemaVersion"`
		Reason            string               `json:"reason"`
		CertificateSHA256 string               `json:"certificateSha256"`
		SubjectKind       MDMRebindSubjectKind `json:"subjectKind"`
	}{1, MDMRebindRefusedReason, hex.EncodeToString(e.certificate[:]), e.kind})
	if err != nil {
		return postgresAuditRecord{}, err
	}
	return postgresAuditRecord{eventType: string(MDMEnrolmentRebindRefused), subject: pgtype.UUID{Bytes: e.subject, Valid: true}, occurredAt: e.at, data: data}, nil
}

// MDMChannelReleaseData is the closed payload of an Owner channel release.
type MDMChannelReleaseData struct {
	SchemaVersion     int       `json:"schemaVersion"`
	TargetEnrolmentID uuid.UUID `json:"targetEnrolmentId"`
	EnrolmentCount    int       `json:"enrolmentCount"`
	ReleasedAt        time.Time `json:"releasedAt"`
}

type mdmChannelReleasedEntry struct {
	actor, receipt uuid.UUID
	data           MDMChannelReleaseData
}

func (mdmChannelReleasedEntry) auditEntry() {}

// NewMDMEnrolmentChannelReleased records an Owner release: the device
// channel's enrolments were disabled without retirement so a re-enrolment
// from another profile lineage may Authenticate.
func NewMDMEnrolmentChannelReleased(actor, receipt uuid.UUID, data MDMChannelReleaseData) (Entry, error) {
	e := mdmChannelReleasedEntry{actor: actor, receipt: receipt, data: data}
	if _, err := e.record(); err != nil {
		return nil, err
	}
	return e, nil
}

func (e mdmChannelReleasedEntry) record() (postgresAuditRecord, error) {
	d := e.data
	if e.actor == uuid.Nil || e.receipt == uuid.Nil || d.SchemaVersion != 1 || d.TargetEnrolmentID == uuid.Nil || d.EnrolmentCount < 1 || d.EnrolmentCount > 1024 || !validAuditOccurredAt(d.ReleasedAt) || d.ReleasedAt.Location() != time.UTC {
		return postgresAuditRecord{}, errors.New("invalid MDM channel release audit")
	}
	data, err := json.Marshal(d)
	if err != nil {
		return postgresAuditRecord{}, err
	}
	return postgresAuditRecord{eventType: string(MDMEnrolmentChannelReleased), actor: pgtype.UUID{Bytes: e.actor, Valid: true}, subject: pgtype.UUID{Bytes: e.receipt, Valid: true}, occurredAt: d.ReleasedAt, data: data}, nil
}

// MDMFirstHoldEndData is the closed payload of an Owner ending a
// first-enrolment channel hold early.
type MDMFirstHoldEndData struct {
	SchemaVersion    int       `json:"schemaVersion"`
	TargetIssuanceID uuid.UUID `json:"targetIssuanceId"`
	IdentityCount    int       `json:"identityCount"`
	EndedAt          time.Time `json:"endedAt"`
}

type mdmFirstHoldEndedEntry struct {
	actor, receipt uuid.UUID
	data           MDMFirstHoldEndData
}

func (mdmFirstHoldEndedEntry) auditEntry() {}

// NewMDMEnrolmentFirstHoldEnded records an Owner ending a first-enrolment
// hold early: the identities holding a channel that has no enrolment yet were
// revoked, so the refused profile named by the target issuance may
// Authenticate.
func NewMDMEnrolmentFirstHoldEnded(actor, receipt uuid.UUID, data MDMFirstHoldEndData) (Entry, error) {
	e := mdmFirstHoldEndedEntry{actor: actor, receipt: receipt, data: data}
	if _, err := e.record(); err != nil {
		return nil, err
	}
	return e, nil
}

func (e mdmFirstHoldEndedEntry) record() (postgresAuditRecord, error) {
	d := e.data
	if e.actor == uuid.Nil || e.receipt == uuid.Nil || d.SchemaVersion != 1 || d.TargetIssuanceID == uuid.Nil || d.IdentityCount < 1 || d.IdentityCount > 1024 || !validAuditOccurredAt(d.EndedAt) || d.EndedAt.Location() != time.UTC {
		return postgresAuditRecord{}, errors.New("invalid MDM first-enrolment hold end audit")
	}
	data, err := json.Marshal(d)
	if err != nil {
		return postgresAuditRecord{}, err
	}
	return postgresAuditRecord{eventType: string(MDMEnrolmentFirstHoldEnded), actor: pgtype.UUID{Bytes: e.actor, Valid: true}, subject: pgtype.UUID{Bytes: e.receipt, Valid: true}, occurredAt: d.EndedAt, data: data}, nil
}

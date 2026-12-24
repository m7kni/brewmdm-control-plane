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
	MDMEnrolmentProfileIssued FoundationEventName = "mdm.enrolment-profile.issued"
	MDMEnrolmentRetired       FoundationEventName = "mdm.enrolment.retired"
)

type mdmEnrolmentLifecycleEntry struct {
	actor, receipt uuid.UUID
	at             time.Time
	issue          *MDMProfileIssueData
	retirement     *MDMEnrolmentRetirementData
}

func (mdmEnrolmentLifecycleEntry) auditEntry() {}

type MDMProfileIssueData struct {
	SchemaVersion int       `json:"schemaVersion"`
	ProfileUUID   uuid.UUID `json:"profileUuid"`
	ProfileSHA256 string    `json:"profileSha256"`
	AccessRights  int       `json:"accessRights"`
	IssuedAt      time.Time `json:"issuedAt"`
	ExpiresAt     time.Time `json:"expiresAt"`
}
type MDMEnrolmentRetirementData struct {
	SchemaVersion       int       `json:"schemaVersion"`
	TargetEnrolmentID   uuid.UUID `json:"targetEnrolmentId"`
	EnrolmentCount      int       `json:"enrolmentCount"`
	IdentityCount       int       `json:"identityCount"`
	LineageCount        int       `json:"lineageCount"`
	ParkedCommandCount  int64     `json:"parkedCommandCount"`
	IdentityDisposition string    `json:"identityDisposition"`
	RetiredAt           time.Time `json:"retiredAt"`
}

func NewMDMEnrolmentProfileIssued(actor, receipt uuid.UUID, data MDMProfileIssueData) (Entry, error) {
	e := mdmEnrolmentLifecycleEntry{actor: actor, receipt: receipt, at: data.IssuedAt, issue: &data}
	_, err := e.record()
	return e, err
}
func NewMDMEnrolmentRetired(actor, receipt uuid.UUID, data MDMEnrolmentRetirementData) (Entry, error) {
	e := mdmEnrolmentLifecycleEntry{actor: actor, receipt: receipt, at: data.RetiredAt, retirement: &data}
	_, err := e.record()
	return e, err
}
func (e mdmEnrolmentLifecycleEntry) record() (postgresAuditRecord, error) {
	invalid := errors.New("invalid MDM lifecycle audit")
	if e.actor == uuid.Nil || e.receipt == uuid.Nil || !validAuditOccurredAt(e.at) || (e.issue == nil) == (e.retirement == nil) {
		return postgresAuditRecord{}, invalid
	}
	var data []byte
	var err error
	name := MDMEnrolmentProfileIssued
	if d := e.issue; d != nil {
		digest, decodeErr := hex.DecodeString(d.ProfileSHA256)
		if d.SchemaVersion != 1 || d.ProfileUUID == uuid.Nil || decodeErr != nil || len(digest) != 32 || hex.EncodeToString(digest) != d.ProfileSHA256 || d.AccessRights != 8191 || !d.IssuedAt.Equal(e.at) || !d.ExpiresAt.Equal(e.at.Add(15*time.Minute)) {
			return postgresAuditRecord{}, invalid
		}
		data, err = json.Marshal(d)
	} else {
		d := e.retirement
		if d.SchemaVersion != 1 || d.TargetEnrolmentID == uuid.Nil || d.EnrolmentCount < 1 || d.EnrolmentCount > 1024 || d.IdentityCount < 1 || d.IdentityCount > 4096 || d.LineageCount < 1 || d.LineageCount > 4096 || d.ParkedCommandCount < 0 || d.IdentityDisposition != "retired-enrolment-denied" || !d.RetiredAt.Equal(e.at) {
			return postgresAuditRecord{}, invalid
		}
		name = MDMEnrolmentRetired
		data, err = json.Marshal(d)
	}
	if err != nil {
		return postgresAuditRecord{}, invalid
	}
	return postgresAuditRecord{eventType: string(name), actor: pgtype.UUID{Bytes: e.actor, Valid: true}, subject: pgtype.UUID{Bytes: e.receipt, Valid: true}, occurredAt: e.at, data: data}, nil
}

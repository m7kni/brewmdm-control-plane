package audit

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
)

// Group version-lock facts (#302). Each names the device group as its subject,
// the new lock row and its revision, and the browser session or agent
// credential that acted. A set fact names the manifest the group now locks to;
// a withdrawal names the manifest it no longer locks to.
const (
	VersionLockGroupLockSet       FoundationEventName = "version-lock.group-lock.set"
	VersionLockGroupLockWithdrawn FoundationEventName = "version-lock.group-lock.withdrawn"
)

// VersionLockGroupLock is one group lock change.
type VersionLockGroupLock struct {
	Event           FoundationEventName
	Actor           uuid.UUID
	Session         uuid.UUID
	AgentCredential uuid.UUID // token ID of an agent grant, instead of Session
	Group           uuid.UUID
	Lock            uuid.UUID
	Revision        int64
	GroupRevision   int64
	// ManifestDigest is the manifest the group now locks to (set) or stopped
	// locking to (withdrawn). PreviousManifestDigest is the manifest a set
	// replaced, if any.
	ManifestDigest         []byte
	PreviousManifestDigest []byte
	At                     time.Time
}

type versionLockGroupLockEntry struct{ fact VersionLockGroupLock }

func (versionLockGroupLockEntry) auditEntry() {}

// NewVersionLockGroupLock validates the closed fact set.
func NewVersionLockGroupLock(fact VersionLockGroupLock) (Entry, error) {
	if !validVersionLockGroupLock(fact) {
		return nil, errors.New("invalid version-lock group lock audit")
	}
	return versionLockGroupLockEntry{fact}, nil
}

func validVersionLockGroupLock(f VersionLockGroupLock) bool {
	if f.Actor == uuid.Nil || (f.Session == uuid.Nil) == (f.AgentCredential == uuid.Nil) || f.Group == uuid.Nil || f.Lock == uuid.Nil ||
		f.Revision <= 0 || f.GroupRevision < 0 || len(f.ManifestDigest) != 32 || !validAuditOccurredAt(f.At) {
		return false
	}
	switch f.Event {
	case VersionLockGroupLockSet:
		return f.PreviousManifestDigest == nil || len(f.PreviousManifestDigest) == 32
	case VersionLockGroupLockWithdrawn:
		return f.PreviousManifestDigest == nil
	default:
		return false
	}
}

func (e versionLockGroupLockEntry) record() (postgresAuditRecord, error) {
	f := e.fact
	if !validVersionLockGroupLock(f) {
		return postgresAuditRecord{}, errors.New("invalid version-lock group lock audit")
	}
	data := map[string]any{
		"schemaVersion":     1,
		"groupId":           f.Group.String(),
		"groupLockId":       f.Lock.String(),
		"groupLockRevision": f.Revision,
		"groupRevision":     f.GroupRevision,
		"manifestDigest":    hex.EncodeToString(f.ManifestDigest),
	}
	if f.AgentCredential != uuid.Nil {
		data["agentCredentialId"] = f.AgentCredential.String()
	} else {
		data["sessionId"] = f.Session.String()
	}
	if f.PreviousManifestDigest != nil {
		data["previousManifestDigest"] = hex.EncodeToString(f.PreviousManifestDigest)
	}
	encoded, err := json.Marshal(data)
	if err != nil {
		return postgresAuditRecord{}, err
	}
	return postgresAuditRecord{eventType: string(f.Event), actor: pgtype.UUID{Bytes: f.Actor, Valid: true}, subject: pgtype.UUID{Bytes: f.Group, Valid: true}, occurredAt: f.At, data: encoded}, nil
}

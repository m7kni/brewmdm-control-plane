package audit

import (
	"encoding/json"
	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
)

// MDMProfileDownloaded identifies access to an immutable profile revision.
const MDMProfileDownloaded FoundationEventName = "mdm.profile.downloaded"

// ProfileDeliveryDownload identifies the dispatched bytes and the session or
// agent grant that read them. Payloads and display names never enter the event.
type ProfileDeliveryDownload struct {
	Actor, Profile, Enrolment, Delivery uuid.UUID
	Session, AgentCredential, AgentUse  uuid.UUID
}

// ProfileEditorRevisionDownload identifies saved authoring bytes, not a dispatch.
// Profile identifies the stored bytes; Document and Revision identify their editor binding.
type ProfileEditorRevisionDownload struct {
	Actor, Profile, Document, Revision uuid.UUID
	Session, AgentCredential, AgentUse uuid.UUID
}

// SavedProfileDownload identifies a stored raw-file revision, not a dispatch.
type SavedProfileDownload struct {
	Actor, Profile, Session, AgentCredential, AgentUse uuid.UUID
}

type profileDownloadEntry struct {
	actor, profile uuid.UUID
	data           map[string]any
}

func (profileDownloadEntry) auditEntry() {}

// NewProfileDeliveryDownload records an unsigned InstallProfile download.
func NewProfileDeliveryDownload(f ProfileDeliveryDownload) (Entry, error) {
	if f.Enrolment == uuid.Nil || f.Delivery == uuid.Nil {
		return nil, errors.New("invalid profile delivery download audit")
	}
	return newProfileDownload(f.Actor, f.Profile, f.Session, f.AgentCredential, f.AgentUse, map[string]any{
		"source": "delivery", "enrolmentId": f.Enrolment, "deliveryId": f.Delivery,
	})
}

// NewProfileEditorRevisionDownload records an unsigned authoring revision download.
func NewProfileEditorRevisionDownload(f ProfileEditorRevisionDownload) (Entry, error) {
	if f.Document == uuid.Nil || f.Revision == uuid.Nil {
		return nil, errors.New("invalid profile editor download audit")
	}
	return newProfileDownload(f.Actor, f.Profile, f.Session, f.AgentCredential, f.AgentUse, map[string]any{
		"source": "editor_document", "documentId": f.Document, "documentRevisionId": f.Revision,
	})
}

// NewSavedProfileDownload records an unsigned raw-file revision download.
func NewSavedProfileDownload(f SavedProfileDownload) (Entry, error) {
	return newProfileDownload(f.Actor, f.Profile, f.Session, f.AgentCredential, f.AgentUse, map[string]any{"source": "profile"})
}

func newProfileDownload(actor, profile, session, agentCredential, agentUse uuid.UUID, data map[string]any) (Entry, error) {
	if actor == uuid.Nil || profile == uuid.Nil || (session == uuid.Nil) == (agentCredential == uuid.Nil) || (agentUse == uuid.Nil) != (agentCredential == uuid.Nil) {
		return nil, errors.New("invalid profile download audit")
	}
	data["schemaVersion"], data["signed"], data["profileId"] = 1, false, profile
	if session != uuid.Nil {
		data["sessionId"] = session
	} else {
		data["agentCredentialId"], data["agentUseId"] = agentCredential, agentUse
	}
	return profileDownloadEntry{actor: actor, profile: profile, data: data}, nil
}

func (e profileDownloadEntry) record() (postgresAuditRecord, error) {
	encoded, err := json.Marshal(e.data)
	if err != nil {
		return postgresAuditRecord{}, err
	}
	return postgresAuditRecord{
		eventType: string(MDMProfileDownloaded), data: encoded,
		actor:   pgtype.UUID{Bytes: e.actor, Valid: true},
		subject: pgtype.UUID{Bytes: e.profile, Valid: true},
	}, nil
}

// ProfileAssignmentDownload identifies the dispatched revision, including retries.
type ProfileAssignmentDownload struct {
	Actor, Profile, Assignment, Session, AgentCredential, AgentUse uuid.UUID
	Revision                                                       int64
}

// NewProfileAssignmentDownload records the immutable assignment binding.
func NewProfileAssignmentDownload(f ProfileAssignmentDownload) (Entry, error) {
	if f.Assignment == uuid.Nil || f.Revision < 1 {
		return nil, errors.New("invalid profile assignment download audit")
	}
	return newProfileDownload(f.Actor, f.Profile, f.Session, f.AgentCredential, f.AgentUse, map[string]any{
		"source": "assignment_revision", "assignmentId": f.Assignment, "revision": f.Revision,
	})
}

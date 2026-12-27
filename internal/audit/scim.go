package audit

import (
	"encoding/json"
	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
)

// SCIM provisioning facts reach the primary audit trail as six closed events.
// A SCIM credential is neither a user nor a device, so these rows carry no
// actor column for it: the credential row id travels in data.scimCredentialId.
const (
	SCIMCredentialRotated FoundationEventName = "scim.credential.rotated" // #nosec G101 -- audit event name, not a credential.
	SCIMGroupMappingSet   FoundationEventName = "scim.group-mapping.set"
	SCIMUserDeactivated   FoundationEventName = "scim.user.deactivated"
	SCIMUserReactivated   FoundationEventName = "scim.user.reactivated"
	SCIMUserRoleChanged   FoundationEventName = "scim.user.role-changed"
	// SCIMUserProvisioned records SCIM-first creation of a local actor, or the
	// first SCIM upsert adopting an actor that signed in or was assigned first.
	SCIMUserProvisioned FoundationEventName = "scim.user.provisioned"
)

// scimEntry holds internal database identities and a role name only. There is
// no free-form metadata argument at this boundary.
type scimEntry struct {
	name         FoundationEventName
	actor        uuid.UUID // the Owner, for credential rotation and group mapping
	subject      uuid.UUID
	credentialID uuid.UUID
	role         string
	origin       string // "created" or "adopted", for SCIMUserProvisioned
}

func (scimEntry) auditEntry() {}

var errSCIMAuditIdentity = errors.New("SCIM audit identity is invalid")

// SCIM facts record the stored role kind. The corresponding assignment
// event identifies the particular custom role by its local key.
func scimRoleValid(role string) bool {
	r := authz.Role(role)
	return r == authz.Custom || authz.ValidRole(r) && !authz.IsStructuralOwner(r)
}

// NewSCIMCredentialRotated records an Owner issuing a replacement SCIM bearer.
// credentialID is the new credential row id.
func NewSCIMCredentialRotated(actorUserID, credentialID uuid.UUID) (Entry, error) {
	if actorUserID == uuid.Nil || credentialID == uuid.Nil {
		return nil, errSCIMAuditIdentity
	}
	return scimEntry{name: SCIMCredentialRotated, actor: actorUserID, subject: credentialID}, nil
}

// NewSCIMGroupMappingSet records an Owner changing a group's role mapping.
func NewSCIMGroupMappingSet(actorUserID uuid.UUID, role string) (Entry, error) {
	if actorUserID == uuid.Nil || !scimRoleValid(role) {
		return nil, errSCIMAuditIdentity
	}
	return scimEntry{name: SCIMGroupMappingSet, actor: actorUserID, role: role}, nil
}

// NewSCIMUserRoleChanged records a role change made through a SCIM credential.
// An empty role records that the user's last console role was removed: the event
// then carries the credential id alone, and the database requires the subject
// to hold no role.
func NewSCIMUserRoleChanged(subjectUserID, credentialID uuid.UUID, role string) (Entry, error) {
	if subjectUserID == uuid.Nil || credentialID == uuid.Nil || role != "" && !scimRoleValid(role) {
		return nil, errSCIMAuditIdentity
	}
	return scimEntry{name: SCIMUserRoleChanged, subject: subjectUserID, credentialID: credentialID, role: role}, nil
}

// NewSCIMUserDeactivated records a SCIM credential disabling a user.
func NewSCIMUserDeactivated(subjectUserID, credentialID uuid.UUID) (Entry, error) {
	if subjectUserID == uuid.Nil || credentialID == uuid.Nil {
		return nil, errSCIMAuditIdentity
	}
	return scimEntry{name: SCIMUserDeactivated, subject: subjectUserID, credentialID: credentialID}, nil
}

// NewSCIMUserReactivated records a SCIM credential re-enabling a user.
func NewSCIMUserReactivated(subjectUserID, credentialID uuid.UUID) (Entry, error) {
	if subjectUserID == uuid.Nil || credentialID == uuid.Nil {
		return nil, errSCIMAuditIdentity
	}
	return scimEntry{name: SCIMUserReactivated, subject: subjectUserID, credentialID: credentialID}, nil
}

// NewSCIMUserProvisioned records a SCIM credential creating a local actor
// (origin "created") or taking ownership of an existing one (origin "adopted").
func NewSCIMUserProvisioned(subjectUserID, credentialID uuid.UUID, origin string) (Entry, error) {
	if subjectUserID == uuid.Nil || credentialID == uuid.Nil || origin != "created" && origin != "adopted" {
		return nil, errSCIMAuditIdentity
	}
	return scimEntry{name: SCIMUserProvisioned, subject: subjectUserID, credentialID: credentialID, origin: origin}, nil
}

func (e scimEntry) record() (postgresAuditRecord, error) {
	record := postgresAuditRecord{eventType: string(e.name)}
	switch e.name {
	case SCIMCredentialRotated:
		if e.actor == uuid.Nil || e.subject == uuid.Nil {
			return postgresAuditRecord{}, errSCIMAuditIdentity
		}
		record.actor = pgtype.UUID{Bytes: e.actor, Valid: true}
		record.subject = pgtype.UUID{Bytes: e.subject, Valid: true}
		record.data = []byte(`{}`)
	case SCIMGroupMappingSet:
		if e.actor == uuid.Nil || !scimRoleValid(e.role) {
			return postgresAuditRecord{}, errSCIMAuditIdentity
		}
		record.actor = pgtype.UUID{Bytes: e.actor, Valid: true}
		record.data = roleData(map[string]string{"role": e.role})
	case SCIMUserRoleChanged:
		if e.subject == uuid.Nil || e.credentialID == uuid.Nil || e.role != "" && !scimRoleValid(e.role) {
			return postgresAuditRecord{}, errSCIMAuditIdentity
		}
		record.subject = pgtype.UUID{Bytes: e.subject, Valid: true}
		facts := map[string]string{"scimCredentialId": e.credentialID.String()}
		if e.role != "" {
			facts["role"] = e.role
		}
		record.data = roleData(facts)
	case SCIMUserDeactivated, SCIMUserReactivated:
		if e.subject == uuid.Nil || e.credentialID == uuid.Nil {
			return postgresAuditRecord{}, errSCIMAuditIdentity
		}
		record.subject = pgtype.UUID{Bytes: e.subject, Valid: true}
		record.data = []byte(`{"scimCredentialId":"` + e.credentialID.String() + `"}`)
	case SCIMUserProvisioned:
		if e.subject == uuid.Nil || e.credentialID == uuid.Nil || e.origin != "created" && e.origin != "adopted" {
			return postgresAuditRecord{}, errSCIMAuditIdentity
		}
		record.subject = pgtype.UUID{Bytes: e.subject, Valid: true}
		record.data = roleData(map[string]string{"scimCredentialId": e.credentialID.String(), "origin": e.origin})
	default:
		return postgresAuditRecord{}, errSCIMAuditIdentity
	}
	return record, nil
}

// roleData encodes closed string facts; json.Marshal escapes any name.
func roleData(facts map[string]string) []byte {
	encoded, err := json.Marshal(facts)
	if err != nil {
		return nil
	}
	return encoded
}

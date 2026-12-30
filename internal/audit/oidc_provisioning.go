package audit

import (
	"encoding/json"
	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
)

// Explicit user assignment, the OIDC admission policy and report contacts
// (#1667). No fact carries the provider subject, a claim or a credential.
const (
	UserPreassigned      FoundationEventName = "user.preassigned"
	OIDCAdmissionChanged FoundationEventName = "oidc.admission.changed"
	// UserContactChanged records that a sign-in recorded or retired the user's
	// report contact.
	UserContactChanged FoundationEventName = "user.contact.changed"
)

// The closed contact changes of UserContactChanged.
const (
	ContactVerified          = "verified"
	ContactDirectoryRecorded = "directory-recorded"
	ContactRetired           = "retired"
)

type oidcProvisioningEntry struct {
	name         FoundationEventName
	actor        uuid.UUID
	subject      uuid.UUID
	role         string
	customRoleID uuid.UUID
	jitEnabled   bool
	revision     int64
	change       string
}

func (oidcProvisioningEntry) auditEntry() {}

// NewUserPreassigned records an Owner's explicit assignment of a new user to a
// preset role (role set, customRoleID empty) or to a custom role (the reverse).
func NewUserPreassigned(actorUserID, subjectUserID, role, customRoleID string) (Entry, error) {
	actor, actorErr := parseCanonicalAuditUUID(actorUserID)
	subject, subjectErr := parseCanonicalAuditUUID(subjectUserID)
	if actorErr != nil || subjectErr != nil || (role == "") == (customRoleID == "") {
		return nil, errors.New("user preassignment audit entry is invalid")
	}
	entry := oidcProvisioningEntry{name: UserPreassigned, actor: actor, subject: subject, role: role}
	if customRoleID != "" {
		custom, err := parseCanonicalAuditUUID(customRoleID)
		if err != nil {
			return nil, errors.New("user preassignment custom role is invalid")
		}
		entry.customRoleID = custom
	} else if !authz.ValidRole(authz.Role(role)) || authz.IsStructuralOwner(authz.Role(role)) {
		return nil, errors.New("user preassignment preset role is invalid")
	}
	return entry, nil
}

// NewOIDCAdmissionChanged records the new just-in-time admission setting and
// the policy revision it produced; the actor is also the subject.
func NewOIDCAdmissionChanged(actorUserID string, jitEnabled bool, revision int64) (Entry, error) {
	actor, err := parseCanonicalAuditUUID(actorUserID)
	if err != nil || revision < 1 {
		return nil, errors.New("OIDC admission audit entry is invalid")
	}
	return oidcProvisioningEntry{name: OIDCAdmissionChanged, actor: actor, subject: actor, jitEnabled: jitEnabled, revision: revision}, nil
}

// NewUserContactChanged records a change to the user's report contact during
// that user's own sign-in. It carries no address.
func NewUserContactChanged(userID, change string) (Entry, error) {
	user, err := parseCanonicalAuditUUID(userID)
	if err != nil || change != ContactVerified && change != ContactDirectoryRecorded && change != ContactRetired {
		return nil, errors.New("user contact audit entry is invalid")
	}
	return oidcProvisioningEntry{name: UserContactChanged, actor: user, subject: user, change: change}, nil
}

func (entry oidcProvisioningEntry) record() (postgresAuditRecord, error) {
	if entry.actor == uuid.Nil || entry.subject == uuid.Nil {
		return postgresAuditRecord{}, errors.New("OIDC provisioning audit entry is invalid")
	}
	var data map[string]any
	switch entry.name {
	case UserPreassigned:
		if entry.customRoleID != uuid.Nil {
			data = map[string]any{"customRoleId": entry.customRoleID.String()}
		} else {
			data = map[string]any{"role": entry.role}
		}
	case OIDCAdmissionChanged:
		data = map[string]any{"jitEnabled": entry.jitEnabled, "revision": entry.revision}
	case UserContactChanged:
		data = map[string]any{"change": entry.change}
	default:
		return postgresAuditRecord{}, errors.New("OIDC provisioning audit event is invalid")
	}
	encoded, err := json.Marshal(data)
	if err != nil {
		return postgresAuditRecord{}, err
	}
	return postgresAuditRecord{
		eventType: string(entry.name), data: encoded,
		actor:   pgtype.UUID{Bytes: entry.actor, Valid: true},
		subject: pgtype.UUID{Bytes: entry.subject, Valid: true},
	}, nil
}

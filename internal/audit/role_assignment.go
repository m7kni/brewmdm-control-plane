package audit

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
)

const (
	UserRoleAssigned  FoundationEventName = "user.role-assigned"
	OIDCRoleFirstUsed FoundationEventName = "oidc.role-first-used"
)

// RoleAssignment contains only local keys. A nil identity denotes a pending
// email assignment, identified by its recipient, never by the address.
type RoleAssignment struct {
	Actor, User, Connection, Identity uuid.UUID
	Source                            string
	Role                              authz.Role
	CustomRole                        uuid.UUID
}

type roleAssignmentEntry struct {
	fact RoleAssignment
	use  uuid.UUID
	id   uuid.UUID
}

func (*roleAssignmentEntry) auditEntry() {}

// AppendRoleAssignment returns the database-generated event key so the writer
// can bind it to the assignment without guessing from audit order.
// The writer checks the custom role is active under the same transaction lock.
func AppendRoleAssignment(ctx context.Context, tx pgx.Tx, appender Appender, fact RoleAssignment) (uuid.UUID, error) {
	entry := &roleAssignmentEntry{fact: fact}
	// A mapping edit can be delegated, but the resulting grant comes from
	// the directory. Keep the context so the appender still links both
	// events to the use without treating the grant as a personal edit.
	if fact.Source != "directory" {
		entry.use, _ = ctx.Value(agentUseKey{}).(uuid.UUID)
	}
	if err := appender.Append(ctx, tx, entry); err != nil {
		return uuid.Nil, err
	}
	if entry.id == uuid.Nil {
		return uuid.Nil, errors.New("missing role assignment event ID")
	}
	return entry.id, nil
}

func (entry *roleAssignmentEntry) record() (postgresAuditRecord, error) {
	f := entry.fact
	invalid := errors.New("invalid role assignment")
	if f.User == uuid.Nil || f.Connection == uuid.Nil || entry.id != uuid.Nil {
		return postgresAuditRecord{}, invalid
	}
	data := map[string]any{"source": f.Source, "connectionId": f.Connection}
	switch f.Source {
	case "directory":
		if f.Actor != uuid.Nil || entry.use != uuid.Nil || f.Identity == uuid.Nil || authz.IsStructuralOwner(f.Role) {
			return postgresAuditRecord{}, invalid
		}
	case "explicit", "edit":
		if f.Actor == uuid.Nil || f.Source == "explicit" && authz.IsStructuralOwner(f.Role) {
			return postgresAuditRecord{}, invalid
		}
		if entry.use != uuid.Nil {
			data["agentUseId"] = entry.use
		}
	default:
		return postgresAuditRecord{}, invalid
	}
	if f.Identity == uuid.Nil {
		data["pendingUserId"] = f.User
	} else {
		data["identityId"] = f.Identity
	}
	switch {
	case f.Role == authz.Custom && f.CustomRole != uuid.Nil:
		data["customRoleId"] = f.CustomRole
	case authz.ValidRole(f.Role) && f.CustomRole == uuid.Nil:
		data["preset"] = f.Role
	default:
		return postgresAuditRecord{}, invalid
	}
	encoded, err := json.Marshal(data)
	return postgresAuditRecord{eventType: string(UserRoleAssigned), actor: pgtype.UUID{Bytes: f.Actor, Valid: f.Actor != uuid.Nil}, subject: pgtype.UUID{Bytes: f.User, Valid: true}, data: encoded}, err
}

type roleFirstUseEntry struct{ user, identity, assignment uuid.UUID }

func (roleFirstUseEntry) auditEntry() {}

// NewOIDCRoleFirstUsed links a successful general sign-in to its assignment.
func NewOIDCRoleFirstUsed(user, identity, assignment uuid.UUID) (Entry, error) {
	if user == uuid.Nil || identity == uuid.Nil || assignment == uuid.Nil {
		return nil, errors.New("invalid role first use")
	}
	return roleFirstUseEntry{user, identity, assignment}, nil
}
func (entry roleFirstUseEntry) record() (postgresAuditRecord, error) {
	data, err := json.Marshal(map[string]uuid.UUID{"assignmentEventId": entry.assignment, "identityId": entry.identity})
	user := pgtype.UUID{Bytes: entry.user, Valid: true}
	return postgresAuditRecord{eventType: string(OIDCRoleFirstUsed), actor: user, subject: user, data: data}, err
}

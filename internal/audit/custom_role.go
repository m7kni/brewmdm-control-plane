package audit

import (
	"encoding/json"
	"errors"
	"slices"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
)

// Custom-role administration (#253). Each fact names the Owner as actor and the
// role as subject. A role's name is never recorded.
const (
	CustomRoleCreated FoundationEventName = "access.role.created"
	CustomRoleUpdated FoundationEventName = "access.role.updated"
	CustomRoleRetired FoundationEventName = "access.role.retired"
)

type customRoleEntry struct {
	name     FoundationEventName
	actor    uuid.UUID
	role     uuid.UUID
	revision int64
	added    []authz.Capability
	removed  []authz.Capability
}

func (customRoleEntry) auditEntry() {}

// NewCustomRoleCreated records a new role at revision one and its capability set.
func NewCustomRoleCreated(actor, role uuid.UUID, capabilities []authz.Capability) (Entry, error) {
	return newCustomRoleEntry(customRoleEntry{name: CustomRoleCreated, actor: actor, role: role, revision: 1, added: capabilities})
}

// NewCustomRoleUpdated records the revision an edit produced and the
// capabilities it added and removed. Both are empty for a rename.
func NewCustomRoleUpdated(actor, role uuid.UUID, revision int64, added, removed []authz.Capability) (Entry, error) {
	return newCustomRoleEntry(customRoleEntry{name: CustomRoleUpdated, actor: actor, role: role, revision: revision, added: added, removed: removed})
}

// NewCustomRoleRetired records a retirement. It changes no stored capability:
// a retired role resolves to none whatever it holds.
func NewCustomRoleRetired(actor, role uuid.UUID, revision int64) (Entry, error) {
	return newCustomRoleEntry(customRoleEntry{name: CustomRoleRetired, actor: actor, role: role, revision: revision})
}

func newCustomRoleEntry(entry customRoleEntry) (Entry, error) {
	entry.added = sortedCapabilities(entry.added)
	entry.removed = sortedCapabilities(entry.removed)
	if _, err := entry.record(); err != nil {
		return nil, err
	}
	return entry, nil
}

func (entry customRoleEntry) record() (postgresAuditRecord, error) {
	invalid := errors.New("custom role audit entry is invalid")
	if entry.actor == uuid.Nil || entry.role == uuid.Nil || !grantableSet(entry.added) || !grantableSet(entry.removed) ||
		entry.added == nil || entry.removed == nil || !slices.IsSorted(entry.added) || !slices.IsSorted(entry.removed) {
		return postgresAuditRecord{}, invalid
	}
	for _, capability := range entry.added {
		if slices.Contains(entry.removed, capability) {
			return postgresAuditRecord{}, invalid
		}
	}
	switch entry.name {
	case CustomRoleCreated:
		if entry.revision != 1 || len(entry.added) == 0 || len(entry.removed) != 0 {
			return postgresAuditRecord{}, invalid
		}
	case CustomRoleUpdated:
		if entry.revision < 2 {
			return postgresAuditRecord{}, invalid
		}
	case CustomRoleRetired:
		if entry.revision < 2 || len(entry.added) != 0 || len(entry.removed) != 0 {
			return postgresAuditRecord{}, invalid
		}
	default:
		return postgresAuditRecord{}, invalid
	}
	data, err := json.Marshal(struct {
		SchemaVersion int                `json:"schemaVersion"`
		Revision      int64              `json:"revision"`
		Added         []authz.Capability `json:"added"`
		Removed       []authz.Capability `json:"removed"`
	}{1, entry.revision, entry.added, entry.removed})
	if err != nil {
		return postgresAuditRecord{}, err
	}
	return postgresAuditRecord{
		eventType: string(entry.name), data: data,
		actor:   pgtype.UUID{Bytes: entry.actor, Valid: true},
		subject: pgtype.UUID{Bytes: entry.role, Valid: true},
	}, nil
}

// grantableSet reports whether every capability is one a custom role may hold,
// each named once.
func grantableSet(capabilities []authz.Capability) bool {
	grantable := authz.Grantable()
	seen := make(map[authz.Capability]bool, len(capabilities))
	for _, capability := range capabilities {
		if !grantable.Has(capability) || seen[capability] {
			return false
		}
		seen[capability] = true
	}
	return true
}

// sortedCapabilities is a sorted copy, never null in JSON.
func sortedCapabilities(capabilities []authz.Capability) []authz.Capability {
	sorted := append(make([]authz.Capability, 0, len(capabilities)), capabilities...)
	slices.Sort(sorted)
	return sorted
}

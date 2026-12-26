package ownerread

import (
	"slices"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
)

// Each secondary disclosure needs an assignment that also passes the primary
// read and its filters. Credentials delegate only the admitted read.
type readPermissions struct {
	primary     authz.Capability
	assignments []auth.Assignment
	delegated   bool
}

func (p readPermissions) field(right authz.Capability, qualified []uuid.UUID) fieldAccess {
	var field fieldAccess
	if p.delegated {
		return fieldAccess{fleet: right == p.primary}
	}
	for _, a := range p.assignments {
		if a.ID == uuid.Nil || !a.Capabilities.HasAll(p.primary, right) || qualified != nil && !slices.Contains(qualified, a.ID) {
			continue
		}
		if !a.Limited {
			return fieldAccess{fleet: true}
		}
		field.ids = append(field.ids, a.ID)
	}
	return field
}

// Has is for fleet-wide disclosures, such as dashboard totals.
func (p readPermissions) Has(right authz.Capability) bool { return p.field(right, nil).fleet }

type fieldAccess struct {
	fleet bool
	ids   []uuid.UUID
}

func (f fieldAccess) available() bool { return f.fleet || len(f.ids) != 0 }

// A field shared by every qualifying assignment needs no further filtering.
func (f fieldAccess) mixed(qualified []uuid.UUID) bool {
	return len(f.ids) > 0 && len(f.ids) < len(qualified)
}

// Scope each optional column independently, without multiplying device rows.
func (scope deviceListScope) fieldFilter(column string) string {
	if column == "ring" && !scope.ring.mixed(scope.qualified) || column == "metadata" && !scope.metadata.mixed(scope.qualified) {
		return ""
	}
	return ` AND EXISTS (SELECT FROM access_scope s JOIN device_groups g ON g.id=s.group_id
		JOIN device_group_memberships m ON m.group_id=g.id AND m.revision=g.current_revision
		WHERE s.` + column + ` AND m.endpoint_id=endpoint.id)`
}

func (scope deviceListScope) mixed() bool {
	return scope.ring.mixed(scope.qualified) || scope.metadata.mixed(scope.qualified)
}

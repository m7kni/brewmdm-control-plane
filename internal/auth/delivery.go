package auth

import (
	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
)

// DeliveryPrincipalSQL is part of the locked selection, so checking a queue
// needs no query per person. Like ResolveActiveUserPrincipal with LockNone it
// reads one committed snapshot without reversing the user/device lock order.
// The caller supplies requester.user_id and applies the device scope function.
const DeliveryPrincipalSQL = `(SELECT jsonb_build_object(
 'user', person.id, 'role', person.role, 'custom', custom.id, 'revision', custom.revision,
 'retired', custom.retired_at IS NOT NULL,
 'grants', ARRAY(SELECT capability FROM custom_role_capabilities WHERE role_id=custom.id))
 FROM users person LEFT JOIN custom_roles custom ON custom.id=person.custom_role_id
 WHERE person.id=requester.user_id AND person.state='active' AND person.role IS NOT NULL
 AND ` + activeOIDCActorSQL + `)`

// DeliveryPrincipal contains only the facts needed by the request route's
// principal resolver. A missing or retired role grants no capabilities.
type DeliveryPrincipal struct {
	User     uuid.UUID
	Role     authz.Role
	Custom   uuid.UUID
	Revision int64
	Retired  bool
	Grants   []string
}

func (d *DeliveryPrincipal) Has(right authz.Capability) bool {
	if d == nil || d.User == uuid.Nil {
		return false
	}
	p, err := resolvedPrincipal(d.User, d.Role, customRole{id: d.Custom, revision: d.Revision, retired: d.Retired, stored: d.Grants})
	return err == nil && p.Capabilities.Has(right)
}

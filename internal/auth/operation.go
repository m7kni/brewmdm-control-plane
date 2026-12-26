package auth

import (
	"context"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/devicescope"
)

// System job purposes and operation keys admitted for explicit internal work.
// Never infer system work from a missing user ID.
const (
	SystemPurposeDynamicAppRemoval = "dynamic-app-removal"
	SystemPurposeScriptRetry       = "managed-script-retry"

	OpKeyDynamicAppRemoval = "system.dynamic-app-removal"
	OpKeyScriptRetry       = "system.managed-script-retry"
)

// Assignment is one role assignment held by a Principal, resolved within the
// caller's transaction. In release A a person holds at most one assignment,
// whose ID is their user ID.
type Assignment struct {
	ID           uuid.UUID
	Role         authz.Role
	CustomRoleID uuid.NullUUID
	RoleRevision int64
	Capabilities authz.CapabilitySet
	Limited      bool
}

// Principal is current database authority, resolved within the caller's
// transaction. Assignments holds every active role assignment the person has;
// no role means an empty slice.
type Principal struct {
	UserID      uuid.UUID
	Assignments []Assignment

	// observedAt is sampled after authority locks, never before a lock wait.
	observedAt time.Time

	// oidc is the session's OIDC provenance. A principal resolved without a
	// session has none.
	oidc oidcProvenance
}

// Actor is the caller for one access decision: a resolved human Principal
// (possibly acting through a token) or an explicit internal SystemJob with a
// closed Purpose and no user, token or assignment IDs.
type Actor struct {
	Principal   Principal
	SystemJob   bool
	Purpose     string
	TokenUse    uuid.NullUUID
	TokenGroups []uuid.UUID
}

// Requirement is one complete clause of an Operation. One role assignment must
// satisfy every capability in All and, when Presets is non-empty, hold one of
// those built-in preset roles. PersonOnly refuses delegated credentials; Fresh
// requires a browser session proof within authz.FreshnessWindow.
type Requirement struct {
	All        []authz.Capability
	Presets    []authz.Role
	PersonOnly bool
	Fresh      bool
}

// Operation names an action and the alternative Requirement clauses that admit
// it. At least one clause must match; an empty Key or empty AnyOf always denies.
type Operation struct {
	Key   string
	AnyOf []Requirement
}

// Evidence records which assignment, group, approval, credential use and
// published membership revision justified one target's permit decision.
type Evidence struct {
	Target            devicescope.Target
	Assignment        uuid.NullUUID
	Group             uuid.NullUUID
	Approval          uuid.NullUUID
	TokenUse          uuid.NullUUID
	PublishedRevision int64
}

// Verdict is the outcome of Decide.
type Verdict uint8

const (
	Deny Verdict = iota
	Invisible
	Permit
)

// Decision is the result of Decide: the Verdict, the sorted distinct
// assignment IDs that qualified for the operation's capabilities and
// prerequisites, per-target Evidence when permitted, and FailedTargets ONLY
// when Result is Deny and every submitted target is readable by the caller.
type Decision struct {
	Result        Verdict
	Qualified     []uuid.UUID
	Evidence      []Evidence
	FailedTargets []devicescope.Target
}

type operationContextKey struct{}

type operationContext struct {
	op      Operation
	targets []devicescope.Target
}

// WithOperation attaches the typed Operation and any extracted targets to ctx
// for downstream service checks in the same request.
func WithOperation(ctx context.Context, op Operation, targets ...devicescope.Target) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, operationContextKey{}, operationContext{
		op:      op,
		targets: slices.Clone(targets),
	})
}

// OperationFromContext returns the Operation and targets attached by
// WithOperation, if any.
func OperationFromContext(ctx context.Context) (Operation, []devicescope.Target, bool) {
	if ctx == nil {
		return Operation{}, nil, false
	}
	stored, ok := ctx.Value(operationContextKey{}).(operationContext)
	if !ok {
		return Operation{}, nil, false
	}
	return stored.op, slices.Clone(stored.targets), true
}

// NavigationCapabilities returns the sorted union of session-projectable
// capabilities across all of a Principal's assignments for session projection
// and navigation display only. Never use it in a service, token or job check.
func (p Principal) NavigationCapabilities() []authz.Capability {
	seen := make(map[authz.Capability]struct{})
	for _, assignment := range p.Assignments {
		for _, capability := range assignment.Capabilities.Values() {
			if authz.SessionProjectedCapability(capability) {
				seen[capability] = struct{}{}
			}
		}
	}
	out := make([]authz.Capability, 0, len(seen))
	for capability := range seen {
		out = append(out, capability)
	}
	slices.Sort(out)
	return out
}

// OperationFor builds an Operation requiring all listed capabilities on
// one complete role assignment.
func OperationFor(key string, capabilities ...authz.Capability) Operation {
	if len(capabilities) == 0 {
		return Operation{Key: key}
	}
	return Operation{
		Key:   key,
		AnyOf: []Requirement{{All: slices.Clone(capabilities)}},
	}
}

// SystemJobActor constructs an explicit internal system actor for one closed
// background purpose.
func SystemJobActor(purpose string) Actor {
	return Actor{SystemJob: true, Purpose: purpose}
}

package groups

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/endpointsecret"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

// AssignedItems lists current authored bindings, not membership-derived
// deliveries or historical executions. Restricted signals a denied or
// unsupported source without reading its rows. Truncated describes visible data only.
type AssignedItems struct {
	GroupID    string         `json:"groupId"`
	Items      []AssignedItem `json:"items"`
	Restricted bool           `json:"restricted"`
	Truncated  bool           `json:"truncated"`
}

type AssignedItem struct {
	Kind     string `json:"kind"`
	ID       string `json:"id"`
	Name     string `json:"name"`
	Relation string `json:"relation"`
}

// AssignmentReader keeps the group inventory read separate from group edits.
// Endpoint-secret metadata is read only through its own service and audit.
type AssignmentReader struct {
	groups  *Service
	secrets *endpointsecret.Service
}

func NewAssignmentReader(groups *Service, secrets *endpointsecret.Service) *AssignmentReader {
	return &AssignmentReader{groups: groups, secrets: secrets}
}

const endpointSecretKind = "endpoint-secret"

// AssignmentRuntimes reflects source routes that are conditional in production.
// Authoring storage can outlive those routes and is not evidence of availability.
type AssignmentRuntimes struct {
	Cohorts, Layers, Posture, InactiveRetirement bool
	TapDistribution, PreauthorisedEnrolment      bool
}

func (r *AssignmentReader) ReadAssignedItems(ctx context.Context, session auth.Session, group string, runtimes AssignmentRuntimes, responseBytes uint64) (AssignedItems, error) {
	if r == nil || !r.groups.valid() || r.secrets == nil {
		return AssignedItems{}, ErrUnavailable
	}
	userID, userErr := canonicalUUID(session.UserID)
	_, sessionErr := canonicalUUID(session.ID)
	delegated := session.AgentGrant != nil
	if session.ReadGrant != nil || userErr != nil || !delegated && (sessionErr != nil || session.Scope != auth.GeneralSession) {
		return AssignedItems{}, ErrForbidden
	}
	groupID, err := canonicalUUID(group)
	if err != nil {
		return AssignedItems{}, ErrNotFound
	}
	result := AssignedItems{GroupID: group, Items: []AssignedItem{}}
	// Reserve the largest envelope (both booleans false), including the
	// HTTP newline. Each accepted item then pays for its escaped JSON and a comma.
	envelope, err := json.Marshal(result)
	if err != nil || uint64(len(envelope))+1 > responseBytes || responseBytes > r.groups.limits.ResponseBytes {
		return AssignedItems{}, ErrUnavailable
	}
	remaining := responseBytes - uint64(len(envelope)) - 1
	// Report unsupported sources from runtime availability alone. Do not
	// bypass native-owner reads for retirement exclusions or preauthorisations,
	// or treat observed taps as authored distributions. Cohort declarations and
	// update policies need a canonical declaration-origin value or a source-owned
	// read; profile and app cohorts remain supported.
	result.Restricted = runtimes.InactiveRetirement || runtimes.TapDistribution || runtimes.PreauthorisedEnrolment || runtimes.Cohorts
	var canReadSecrets bool
	err = store.WithTx(ctx, r.groups.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return ErrUnavailable
		}
		actor, err := auth.ResolveActorForSession(ctx, tx, session, now, authz.DeviceGroupsRead, auth.LockNone)
		if errors.Is(err, auth.ErrSessionUnavailable) {
			return ErrForbidden
		}
		if err != nil {
			return ErrUnavailable
		}
		qualified, err := auth.QualifyForList(ctx, tx, actor, auth.OperationFor("groups.assignments", authz.DeviceGroupsRead))
		if err != nil {
			return ErrForbidden
		}
		var covered []uuid.UUID
		if err := tx.QueryRow(ctx, `SELECT ARRAY(SELECT DISTINCT assignment_id FROM public.access_rows($1::uuid,$2::uuid[],false,NULL::uuid[])
		 WHERE (fleet OR group_id=$3) AND EXISTS(SELECT FROM device_groups WHERE id=$3))`, userID, qualified, groupID).Scan(&covered); err != nil {
			return ErrUnavailable
		}
		principal := actor.Principal
		principal.Assignments = slices.DeleteFunc(principal.Assignments, func(a auth.Assignment) bool { return !slices.Contains(covered, a.ID) })
		if len(principal.Assignments) == 0 {
			return ErrNotFound
		}
		for _, source := range assignmentSources {
			if !runtimes.allows(source.kind) {
				continue // The corresponding runtime read is off, even for an Owner.
			}
			if !principal.HasCompleteCapability(authz.DeviceGroupsRead, source.capability) {
				result.Restricted = true
				continue // Do not read rows, existence, or counts from a denied source.
			}
			if err := readAssignmentSource(ctx, tx, groupID, now, r.groups.limits.PageItems, source, &result, &remaining); err != nil {
				return err
			}
		}
		// Endpoint secret metadata is device-secret authority, which an agent
		// grant does not carry: the grant sees the list as restricted.
		canReadSecrets = !delegated && principal.HasCompleteCapability(authz.DeviceGroupsRead, authz.EndpointSecretsManage)
		return nil
	})
	if err != nil {
		return AssignedItems{}, err
	}
	// Finish the snapshot first. A separate source transaction must not wait
	// for another pool slot while the group snapshot still holds one.
	if !canReadSecrets {
		result.Restricted = true
		return result, nil
	}
	secretShape := AssignedItem{Kind: endpointSecretKind, Relation: "targeted"}
	secretWire, err := json.Marshal(secretShape)
	if err != nil {
		return AssignedItems{}, ErrUnavailable
	}
	// ID and escaped label contents are charged by the secret service before
	// it commits the audit. Reserve the rest of the wire shape and a comma.
	items, truncated, err := r.secrets.ListGroupMetadata(ctx, session, group, r.groups.limits.PageItems, remaining, uint64(len(secretWire))+1)
	if errors.Is(err, endpointsecret.ErrForbidden) {
		// The current role or session may have changed after the group snapshot.
		result.Restricted = true
		return result, nil
	}
	if err != nil {
		return AssignedItems{}, ErrUnavailable // Including audit append or commit failure.
	}
	for _, item := range items {
		result.Items = append(result.Items, AssignedItem{Kind: endpointSecretKind, ID: item.ID, Name: item.Name, Relation: "targeted"})
	}
	result.Truncated = result.Truncated || truncated
	return result, nil
}

type assignmentSource struct {
	kind       string
	capability authz.Capability
	query      string // Static projection of id, name and relation; always matches scope.group_id.
}

func readAssignmentSource(ctx context.Context, tx pgx.Tx, groupID uuid.UUID, now time.Time, pageItems uint64, source assignmentSource, result *AssignedItems, remaining *uint64) error {
	// Find at most one page plus its overflow witness. An over-budget label
	// is NULL on the wire, not a clipped name or an unbounded driver value.
	// The running sum also bounds label bytes sent by this query if pgx drains
	// the remaining rows. Go charges the exact escaped wire size below.
	query := `WITH scope AS (SELECT $1::uuid AS group_id, $2::timestamptz AS observed_at, $4::bigint AS label_budget),
		candidates AS (
			SELECT item.id, CASE WHEN octet_length(item.name) <= $4 THEN item.name END AS name, item.relation
			FROM (` + source.query + `) AS item(id, name, relation)
			ORDER BY item.id, item.relation LIMIT $3
		)
		SELECT id::text,
			CASE WHEN sum(coalesce(octet_length(name), 0)) OVER (ORDER BY id, relation ROWS UNBOUNDED PRECEDING) <= $4 THEN name END,
			relation FROM candidates ORDER BY id, relation`
	args := []any{groupID, now, pageItems + 1, *remaining}
	if source.query == workloadAssignments {
		args = append(args, source.kind)
	}
	rows, err := tx.Query(ctx, query, args...)
	if err != nil {
		return ErrUnavailable
	}
	defer rows.Close()
	var count uint64
	for rows.Next() {
		if count == pageItems {
			result.Truncated = true
			break
		}
		count++
		item := AssignedItem{Kind: source.kind}
		var name *string
		if err := rows.Scan(&item.ID, &name, &item.Relation); err != nil {
			return ErrUnavailable
		}
		if name == nil || uint64(len(*name)) >= *remaining {
			result.Truncated = true
			continue
		}
		item.Name = *name
		encoded, err := json.Marshal(item)
		if err != nil {
			return ErrUnavailable
		}
		cost := uint64(len(encoded)) + 1
		if cost > *remaining {
			result.Truncated = true
			continue
		}
		*remaining -= cost
		result.Items = append(result.Items, item)
	}
	if rows.Err() != nil {
		return ErrUnavailable
	}
	return nil
}

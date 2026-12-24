// Package policyassignmentstate projects whether an active endpoint has an
// effective policy selected and whether that selected policy was applied.
package policyassignmentstate

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

var (
	ErrForbidden    = errors.New("policy assignment state authority is unavailable")
	ErrInvalidInput = errors.New("policy assignment state input is invalid")
	ErrUnavailable  = errors.New("policy assignment state service is unavailable")
)

const MaximumEndpointIDs = 500

type State string

const (
	NoPolicyAssigned         State = "no-policy-assigned"
	PolicyAssignedNotApplied State = "policy-assigned-not-applied"
	PolicyApplied            State = "policy-applied"
)

type Item struct {
	EndpointID string `json:"endpointId"`
	State      State  `json:"state"`
}

type Response struct {
	Items                 []Item `json:"items"`
	NoPolicyAssignedCount int64  `json:"noPolicyAssignedCount"`
}

type Service struct{ pool *pgxpool.Pool }

func NewService(pool *pgxpool.Pool) *Service { return &Service{pool: pool} }

// Read returns states for the requested active endpoints and the fleet-wide
// count from the same selection query. A selected baseline is authoritative
// even if its payload is a no-op; delivery and acknowledgement evidence alone
// determine whether it was applied.
func (service *Service) Read(ctx context.Context, session auth.Session, endpointIDs []string) (Response, error) {
	ids, err := canonicalEndpointIDs(endpointIDs)
	if err != nil {
		return Response{}, ErrInvalidInput
	}
	if service == nil || service.pool == nil || ctx == nil || (session.AgentGrant == nil && session.Scope != authz.GeneralSession) {
		return Response{}, ErrForbidden
	}
	result := Response{Items: []Item{}}
	err = store.WithTx(ctx, service.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return ErrUnavailable
		}
		err = auth.RequireActorCapabilityRead(ctx, tx, session, now, authz.FleetRead)
		if err != nil {
			if errors.Is(err, auth.ErrSessionUnavailable) {
				return ErrForbidden
			}
			return fmt.Errorf("read policy assignment role: %w", err)
		}
		if err := tx.QueryRow(ctx, `WITH selected AS (`+policyAssignmentSelection+`) SELECT count(*) FROM selected WHERE baseline_revision IS NULL`).Scan(&result.NoPolicyAssignedCount); err != nil {
			return fmt.Errorf("count policy assignment state: %w", err)
		}
		if len(ids) == 0 {
			return nil
		}
		rows, err := tx.Query(ctx, policyAssignmentStateQuery, ids)
		if err != nil {
			return fmt.Errorf("read policy assignment state: %w", err)
		}
		defer rows.Close()
		for rows.Next() {
			var item Item
			if err := rows.Scan(&item.EndpointID, &item.State); err != nil {
				return err
			}
			if !validItem(item) {
				return ErrUnavailable
			}
			result.Items = append(result.Items, item)
		}
		if err := rows.Err(); err != nil {
			return fmt.Errorf("iterate policy assignment state: %w", err)
		}
		return nil
	})
	if err != nil {
		return Response{}, classify(err)
	}
	return result, nil
}

// Conformance is one active endpoint's effective Homebrew policy baseline and
// the newest application report for its newest delivery. BaselineRevision is
// nil when no policy is selected. Outcome is the agent's acknowledgement
// (applied, refused or failed) and ReportedAt when the server received it;
// both are empty while that delivery is unacknowledged or nothing was
// delivered for the selected baseline.
type Conformance struct {
	BaselineRevision *int64
	Outcome          string
	ReportedAt       *time.Time
}

// ReadConformance reads Conformance for the listed endpoints in the caller's
// snapshot, from the same selection Read classifies. An endpoint that is not
// active is absent. It checks no session: the caller authorises its read.
func ReadConformance(ctx context.Context, tx pgx.Tx, endpointIDs []uuid.UUID) (map[uuid.UUID]Conformance, error) {
	result := map[uuid.UUID]Conformance{}
	if len(endpointIDs) == 0 {
		return result, nil
	}
	rows, err := tx.Query(ctx, policyConformanceQuery, endpointIDs)
	if err != nil {
		return nil, fmt.Errorf("read policy conformance: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var id uuid.UUID
		var item Conformance
		var outcome *string
		if err := rows.Scan(&id, &item.BaselineRevision, &outcome, &item.ReportedAt); err != nil {
			return nil, err
		}
		if outcome != nil && item.ReportedAt != nil {
			at := item.ReportedAt.UTC()
			item.Outcome, item.ReportedAt = *outcome, &at
		} else {
			item.ReportedAt = nil
		}
		result[id] = item
	}
	return result, rows.Err()
}

func canonicalEndpointIDs(input []string) ([]uuid.UUID, error) {
	if len(input) > MaximumEndpointIDs {
		return nil, ErrInvalidInput
	}
	seen := make(map[uuid.UUID]struct{}, len(input))
	result := make([]uuid.UUID, 0, len(input))
	for _, raw := range input {
		value, err := canonicalid.Read(raw)
		if err != nil {
			return nil, ErrInvalidInput
		}
		if _, exists := seen[value]; exists {
			return nil, ErrInvalidInput
		}
		seen[value] = struct{}{}
		result = append(result, value)
	}
	return result, nil
}

func validItem(item Item) bool {
	return canonicalid.Valid(item.EndpointID) && (item.State == NoPolicyAssigned || item.State == PolicyAssignedNotApplied || item.State == PolicyApplied)
}

func classify(err error) error {
	if errors.Is(err, ErrForbidden) || errors.Is(err, ErrInvalidInput) || errors.Is(err, ErrUnavailable) {
		return err
	}
	return ErrUnavailable
}

const policyAssignmentSelection = `
	SELECT endpoint.id,
	       COALESCE(device_selection.baseline_revision, group_selection.baseline_revision,
	                NULLIF(policy_state.current_baseline_revision, 0)) AS baseline_revision
	FROM managed_endpoints AS endpoint
	CROSS JOIN policy_state
	LEFT JOIN LATERAL (
		SELECT baseline_revision FROM policy_scoped_activations
		WHERE selector_kind='device' AND endpoint_id=endpoint.id
		ORDER BY baseline_revision DESC LIMIT 1
	) AS device_selection ON true
	LEFT JOIN LATERAL (
		WITH latest AS (
			SELECT DISTINCT ON (group_id) baseline_revision, group_id, group_revision, group_priority
			FROM policy_scoped_activations WHERE selector_kind='group'
			ORDER BY group_id, baseline_revision DESC
		)
		SELECT latest.baseline_revision FROM latest
		JOIN device_group_memberships AS membership ON membership.group_id=latest.group_id AND membership.revision=latest.group_revision
		WHERE membership.endpoint_id=endpoint.id
		ORDER BY latest.group_priority DESC, latest.baseline_revision DESC LIMIT 1
	) AS group_selection ON device_selection.baseline_revision IS NULL
	WHERE endpoint.status='active'`

const policyConformanceQuery = `
	WITH selected AS (` + policyAssignmentSelection + `)
	SELECT selected.id, selected.baseline_revision, latest.outcome, latest.received_at
	FROM selected
	LEFT JOIN LATERAL (
		SELECT acknowledgement.application_state AS outcome, acknowledgement.received_at
		FROM policy_delivery_records AS delivery
		LEFT JOIN policy_application_state_projection AS acknowledgement ON acknowledgement.endpoint_id=delivery.endpoint_id AND acknowledgement.effective_revision=delivery.effective_revision
		WHERE delivery.endpoint_id=selected.id AND delivery.baseline_revision=selected.baseline_revision
		ORDER BY delivery.delivered_at DESC, delivery.effective_revision DESC LIMIT 1
	) AS latest ON true
	WHERE selected.id = ANY($1::uuid[])`

const policyAssignmentStateQuery = `
	WITH selected AS (` + policyAssignmentSelection + `),
	classified AS (
		SELECT selected.id,
			CASE
				WHEN selected.baseline_revision IS NULL THEN 'no-policy-assigned'
				WHEN latest.application_state = 'applied' THEN 'policy-applied'
				ELSE 'policy-assigned-not-applied'
			END AS state
		FROM selected
		LEFT JOIN LATERAL (
			SELECT COALESCE(projection.application_state, 'unknown') AS application_state
			FROM policy_delivery_records AS delivery
			LEFT JOIN policy_application_state_projection AS projection ON projection.endpoint_id=delivery.endpoint_id AND projection.effective_revision=delivery.effective_revision
			WHERE delivery.endpoint_id=selected.id AND delivery.baseline_revision=selected.baseline_revision
			ORDER BY delivery.delivered_at DESC, delivery.effective_revision DESC LIMIT 1
		) AS latest ON true
	)
	SELECT classified.id::text, classified.state
	FROM classified
	WHERE classified.id = ANY($1::uuid[])
	ORDER BY classified.id`

package agentrollout

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/groups"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/inventory"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

// DeliveryView is one automatic enrolment of an agent as the group page shows
// it. It never holds a token or anything derived from one.
type DeliveryView struct {
	ID          string `json:"id"`
	EnrolmentID string `json:"enrolmentId"`
	// DeviceName is nil when the Mac has not reported one or the reader may not
	// read devices.
	DeviceName     *string `json:"deviceName"`
	Attempt        int     `json:"attempt"`
	OwnerRequested bool    `json:"ownerRequested"`
	State          string  `json:"state"`
	CloseReason    *string `json:"closeReason"`
	// Contested is true when a second device key presented the used token.
	Contested bool `json:"contested"`
	// WaitingRequest is set when the token sent to this Mac is unused and a
	// request to approve an agent that names the Mac waits for a person. It
	// says which fact of the Mac the request names: WaitingBySerialNumber or
	// WaitingByDeviceName. It is nil for a reader who may not read devices.
	WaitingRequest *string `json:"waitingRequest"`
	// RetryAvailable is true for the last delivery of a Mac when it closed
	// without an enrolment, or the agent it enrolled is no longer active. Retry
	// checks the Mac again and may still refuse.
	RetryAvailable bool       `json:"retryAvailable"`
	EndpointID     *string    `json:"endpointId"`
	CreatedAt      time.Time  `json:"createdAt"`
	DeliveredAt    *time.Time `json:"deliveredAt"`
	SettledAt      *time.Time `json:"settledAt"`
}

// DeliveryPage lists a group's deliveries, newest first.
type DeliveryPage struct {
	Items      []DeliveryView `json:"items"`
	NextCursor *string        `json:"nextCursor"`
}

// How a waiting approval request names a Mac, the stronger first.
const (
	WaitingBySerialNumber = "serial-number"
	WaitingByDeviceName   = "device-name"
)

// waitingRequestSQL explains a token the Mac was sent and no agent used, on a
// delivery still waiting or on the Mac's last one once it expired. A request
// made with a person's approval in mind names no hardware, so it is matched on
// the name the agent proposed: the setup file and the agent both write the
// computer name then the serial number. Requests made with a token are left out.
const waitingRequestSQL = `CASE WHEN $1::boolean AND delivery.delivered_at IS NOT NULL
  AND (delivery.state='delivered' OR (delivery.state='closed' AND delivery.close_reason='expired'
   AND NOT EXISTS (SELECT 1 FROM mdm_agent_rollout_deliveries newer WHERE newer.enrolment_id=delivery.enrolment_id
    AND (newer.created_at,newer.id)>(delivery.created_at,delivery.id))))
  AND NOT EXISTS (SELECT 1 FROM preauthorized_enrollment_authorizations used WHERE used.managed_delivery_id=delivery.id AND used.state='consumed')
 THEN (SELECT CASE
   WHEN bool_or(upper(claim.proposed_name)=upper(mac.serial_number)
    OR right(upper(claim.proposed_name),length(mac.serial_number)+1)=' '||upper(mac.serial_number)) THEN '` + WaitingBySerialNumber + `'
   WHEN bool_or(lower(claim.proposed_name)=lower((SELECT name.value#>>'{}' FROM mdm_inventory_facts name
    WHERE name.enrolment_id=delivery.enrolment_id AND name.path='` + inventory.DeviceNamePath + `'))) THEN '` + WaitingByDeviceName + `'
   END
  FROM device_enrollment_claims claim
  JOIN mdm_enrolments e ON e.id=delivery.enrolment_id
  JOIN mdm_devices mac ON mac.device_channel_id=e.device_channel_id
  WHERE claim.status='proof_verified' AND claim.completion_refusal_reason IS NULL AND claim.expires_at>clock_timestamp()
   AND NOT EXISTS (SELECT 1 FROM preauthorized_enrollment_authorization_uses token WHERE token.claim_id=claim.id))
 END`

const deliveryViewSQL = `SELECT delivery.id::text,delivery.enrolment_id::text,
 CASE WHEN $1::boolean THEN (SELECT name.value#>>'{}' FROM mdm_inventory_facts name WHERE name.enrolment_id=delivery.enrolment_id AND name.path='` + inventory.DeviceNamePath + `') END,
 delivery.attempt,delivery.owner_requested,delivery.state,delivery.close_reason,delivery.contested_at IS NOT NULL,
 ` + waitingRequestSQL + `,
 (delivery.state='closed' OR (delivery.state='enrolled' AND NOT EXISTS (SELECT 1 FROM managed_endpoints agent WHERE agent.id=delivery.endpoint_id AND agent.status='active')))
  AND NOT EXISTS (SELECT 1 FROM mdm_agent_rollout_deliveries later WHERE later.enrolment_id=delivery.enrolment_id
  AND (later.created_at,later.id)>(delivery.created_at,delivery.id)),
 delivery.endpoint_id::text,delivery.created_at,delivery.delivered_at,delivery.settled_at
 FROM mdm_agent_rollout_deliveries delivery`

const listDeliveriesSQL = deliveryViewSQL + ` WHERE delivery.source_group_id=$2 AND ($3::uuid IS NULL OR (delivery.created_at,delivery.id)<
 (SELECT previous.created_at,previous.id FROM mdm_agent_rollout_deliveries previous WHERE previous.id=$3 AND previous.source_group_id=$2))
 ORDER BY delivery.created_at DESC,delivery.id DESC LIMIT $4`

const readDeliverySQL = deliveryViewSQL + ` WHERE delivery.id=$2`

func scanView(row pgx.CollectableRow) (DeliveryView, error) {
	var view DeliveryView
	err := row.Scan(&view.ID, &view.EnrolmentID, &view.DeviceName, &view.Attempt, &view.OwnerRequested, &view.State, &view.CloseReason, &view.Contested, &view.WaitingRequest, &view.RetryAvailable, &view.EndpointID, &view.CreatedAt, &view.DeliveredAt, &view.SettledAt)
	view.CreatedAt = view.CreatedAt.UTC()
	for _, at := range []*time.Time{view.DeliveredAt, view.SettledAt} {
		if at != nil {
			*at = at.UTC()
		}
	}
	return view, err
}

// ListDeliveries returns a page of the deliveries a group's setting started. It
// needs device-groups.read; device names also need fleet.read. cursor is the
// last page's NextCursor, or empty.
func (service *Service) ListDeliveries(ctx context.Context, session auth.Session, group, cursor string) (DeliveryPage, error) {
	groupID, ok := canonicalID(group)
	if !ok {
		return DeliveryPage{}, groups.ErrNotFound
	}
	var after *uuid.UUID
	if cursor != "" {
		id, ok := canonicalID(cursor)
		if !ok {
			return DeliveryPage{}, groups.ErrInvalid
		}
		after = &id
	}
	page := DeliveryPage{Items: []DeliveryView{}}
	err := store.WithTx(ctx, service.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return groups.ErrUnavailable
		}
		if err := auth.RequireActorCapabilityRead(ctx, tx, session, now, authz.DeviceGroupsRead); errors.Is(err, auth.ErrSessionUnavailable) {
			return groups.ErrForbidden
		} else if err != nil {
			return groups.ErrUnavailable
		}
		names := true
		if err := auth.RequireActorSecondaryRead(ctx, tx, session, now, authz.DeviceGroupsRead, authz.FleetRead, false); errors.Is(err, auth.ErrSessionUnavailable) {
			names = false
		} else if err != nil {
			return groups.ErrUnavailable
		}
		var exists bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM device_groups WHERE id=$1)`, groupID).Scan(&exists); err != nil {
			return groups.ErrUnavailable
		}
		if !exists {
			return groups.ErrNotFound
		}
		rows, err := tx.Query(ctx, listDeliveriesSQL, names, groupID, after, service.limits.PageItems+1)
		if err != nil {
			return groups.ErrUnavailable
		}
		items, err := pgx.CollectRows(rows, scanView)
		if err != nil {
			return groups.ErrUnavailable
		}
		if len(items) > service.limits.PageItems {
			items = items[:service.limits.PageItems]
			next := items[len(items)-1].ID
			page.NextCursor = &next
		}
		page.Items = append(page.Items, items...)
		return nil
	})
	if err != nil {
		return DeliveryPage{}, err
	}
	return page, nil
}

// Retry starts another delivery for one Mac now, with no wait and a fresh
// count of attempts. It needs the authority that turns a rollout on, and the
// Mac must still qualify: it is in a group with the setting on, has the agent
// installed and has no agent linked to it.
func (service *Service) Retry(ctx context.Context, session auth.Session, enrolment string) (DeliveryView, error) {
	id, ok := canonicalID(enrolment)
	if !ok {
		return DeliveryView{}, groups.ErrNotFound
	}
	if !service.canMint() {
		return DeliveryView{}, ErrNotEligible
	}
	user, sessionID, err := auth.OperationIdentity(session)
	if err != nil || session.ReadGrant != nil {
		return DeliveryView{}, groups.ErrForbidden
	}
	credential := uuid.Nil
	if session.AgentGrant != nil {
		credential = session.AgentGrant.TokenID
	}
	right, err := installRight()
	if err != nil {
		return DeliveryView{}, groups.ErrUnavailable
	}
	var view DeliveryView
	err = store.WithTx(ctx, service.pool, pgx.TxOptions{IsoLevel: pgx.ReadCommitted}, func(tx pgx.Tx) error {
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return groups.ErrUnavailable
		}
		if err := groups.RequireAgentRolloutAuthority(ctx, tx, session, now); err != nil {
			return err
		}
		var channel string
		if err := tx.QueryRow(ctx, `SELECT device_channel_id FROM mdm_enrolments WHERE id=$1`, id).Scan(&channel); errors.Is(err, pgx.ErrNoRows) {
			return groups.ErrNotFound
		} else if err != nil {
			return groups.ErrUnavailable
		}
		if locked, err := lockMac(ctx, tx, id, channel); err != nil || !locked {
			return groups.ErrUnavailable
		}
		var running bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM mdm_agent_rollout_deliveries WHERE enrolment_id=$1 AND state IN ('queued','delivered'))`, id).Scan(&running); err != nil {
			return groups.ErrUnavailable
		}
		if running {
			return ErrInProgress
		}
		found, eligible, err := scanTarget(tx.QueryRow(ctx, eligibleTargetSQL, right, id))
		if err != nil {
			return groups.ErrUnavailable
		}
		if eligible {
			_, eligible, err = agentVariant(ctx, tx, id)
			if err != nil {
				return groups.ErrUnavailable
			}
		}
		if !eligible {
			return ErrNotEligible
		}
		started, err := service.start(ctx, tx, id, found, true)
		if err != nil {
			return groups.ErrUnavailable
		}
		entry, err := audit.NewMDMAgentRolloutRetryRequested(started.fact(started.createdAt), user, sessionID, credential)
		if err != nil {
			return groups.ErrUnavailable
		}
		if err := audit.NewPostgresAppender().Append(ctx, tx, entry); err != nil {
			return groups.ErrUnavailable
		}
		if err := auth.RecordAgentResource(ctx, tx, started.id.String()); err != nil {
			return groups.ErrUnavailable
		}
		rows, err := tx.Query(ctx, readDeliverySQL, false, started.id)
		if err != nil {
			return groups.ErrUnavailable
		}
		if view, err = pgx.CollectExactlyOneRow(rows, scanView); err != nil {
			return groups.ErrUnavailable
		}
		return nil
	})
	if err != nil {
		return DeliveryView{}, err
	}
	return view, nil
}

func canonicalID(text string) (uuid.UUID, bool) { return canonicalid.Parse(text) }

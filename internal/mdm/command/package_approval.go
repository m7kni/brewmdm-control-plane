package command

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/devicescope"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue/observation"
)

// A selected token never has generic command authority. Only an exact
// one-off binding can reach its product check, on every send. Otherwise keep
// the ordinary decision and recheck scoped offers before first release.
func packageHandoff(ctx context.Context, tx pgx.Tx, enrolment, commandID uuid.UUID, ordinaryAllowed, first bool, expires, now time.Time) (auth.Handoff, error) {
	fallback := auth.Close
	if ordinaryAllowed {
		fallback = auth.Allow
	}
	var request, item, revision, user uuid.UUID
	var use uuid.NullUUID
	var selected bool
	err := tx.QueryRow(ctx, `SELECT d.id, COALESCE(o.item_id,r.item_id), COALESCE(o.revision_id,r.revision_id), c.agent_use_id,
 c.requested_by_user_id, e.id IS NOT NULL AND e.actor_user_id IS NULL
 FROM mdm_commands c
 JOIN mdm_enterprise_application_deliveries d ON d.command_uuid=c.command_uuid AND d.enrolment_id=$2
 LEFT JOIN mdm_package_catalogue_one_off_deliveries o ON o.delivery_id=d.id
 LEFT JOIN mdm_package_catalogue_mac_requests r ON r.id=d.id AND r.enrolment_id=d.enrolment_id
 LEFT JOIN api_token_audit_events e ON e.id=c.agent_use_id AND e.operation='use' AND e.actor_kind='api-token'
 WHERE c.id=$1 AND c.request_authority=$3 AND c.requested_by_user_id IS NOT NULL
 AND (o.delivery_id IS NOT NULL OR r.id IS NOT NULL)`, commandID, enrolment, string(authz.OperationsCreate)).Scan(&request, &item, &revision, &use, &user, &selected)
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && !selected && (!ordinaryAllowed || !first)) {
		return fallback, nil
	}
	if err != nil {
		return auth.Defer, err
	}
	pending := auth.Pending{RequestID: request, UserID: user, TokenUse: use, ExpiresAt: expires,
		Target:    devicescope.Target{Kind: devicescope.TargetEnrolment, ID: enrolment},
		Operation: auth.OperationFor(auth.OpKeyPackageInstallDelivery, authz.OperationsCreate, authz.FleetRead)}
	deadline, _ := ctx.Deadline()
	decision, err := auth.CheckDeliveryWith(ctx, tx, pending, deadline, func(ctx context.Context, sp pgx.Tx, actor auth.Actor, d auth.Delivery) (auth.Delivery, error) {
		if !selected {
			fleet, err := auth.Decide(ctx, sp, actor, pending.Operation)
			if err != nil || fleet.Result == auth.Permit {
				return d, err
			}
		}
		id, covered, err := observation.PackageApproval(ctx, sp, item, revision, enrolment, true)
		if err != nil {
			return auth.Delivery{}, err
		}
		if !covered {
			d.Result, d.Reason = auth.Close, string(audit.AccessDeliveryOfferEnded)
		} else {
			d.Evidence.Approval = uuid.NullUUID{UUID: id, Valid: true}
		}
		return d, nil
	})
	if err != nil || decision.Result != auth.Close {
		return decision.Result, err
	}
	entry, err := auth.DeliveryAuditEntry(pending, decision, now)
	if err != nil {
		return auth.Defer, err
	}
	return auth.Close, audit.NewPostgresAppender().Append(ctx, tx, entry)
}

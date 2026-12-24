package ownerread

import (
	"context"
	"encoding/json"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	protocol "github.com/m7kni/brewmdm-protocol/go/upgradesafety"
)

// UpgradeDeferral is the last accepted report for an upgrade offer, not a live
// observation or an upgrade result.
type UpgradeDeferral struct {
	DeferralID              string                         `json:"deferralId"`
	DeviceID                string                         `json:"deviceId"`
	DeviceName              string                         `json:"deviceName"`
	PackageKind             string                         `json:"packageKind"`
	PackageIdentity         string                         `json:"packageIdentity"`
	TargetVersion           string                         `json:"targetVersion"`
	State                   protocol.StateV1               `json:"state"`
	DeadlineAt              *time.Time                     `json:"deadlineAt"`
	DeadlineDisposition     protocol.DeadlineDispositionV1 `json:"deadlineDisposition"`
	DeferralCount           int64                          `json:"deferralCount"`
	BlockingProcessEvidence string                         `json:"blockingProcessEvidence"`
	OfferLeaseElapsed       *bool                          `json:"offerLeaseElapsed"`
	AcceptedAt              time.Time                      `json:"acceptedAt"`
}

// UpgradeDeferralPage is a bounded view of accepted reports on active devices.
// AsOf is the server time for report ages and offer lease comparisons.
type UpgradeDeferralPage struct {
	Items     []UpgradeDeferral `json:"items"`
	Truncated bool              `json:"truncated"`
	AsOf      time.Time         `json:"asOf"`
}

// UpgradeDeferrals reads accepted reports. No report is inferred from a
// configured or elapsed deadline. The Owner-reserved policy.activate
// capability is required for this fleet-wide view.
func (service *Service) UpgradeDeferrals(ctx context.Context, session auth.Session) (UpgradeDeferralPage, error) {
	if session.ReadGrant != nil {
		return UpgradeDeferralPage{}, ErrForbidden
	}
	result := UpgradeDeferralPage{Items: []UpgradeDeferral{}}
	err := service.withAuthorized(ctx, session, authz.PolicyActivate, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `SELECT statement_timestamp()`).Scan(&result.AsOf); err != nil {
			return err
		}
		result.AsOf = result.AsOf.UTC()
		envelope, err := json.Marshal(result)
		if err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `
			SELECT report.deferral_id, device.id, device.name, report.package_kind,
			       report.package_identity, report.target_version, report.state,
			       report.deadline_at, report.deadline_disposition, report.deferral_count, report.accepted_at,
			       attempt.lease_expires_at <= $2
			FROM upgrade_safety_deferrals AS report
			JOIN managed_endpoints AS device ON device.id = report.device_id
			LEFT JOIN operation_delivery_attempts AS attempt ON attempt.id = report.delivery_attempt_id
			    AND attempt.operation_id = report.operation_id AND attempt.endpoint_id = report.device_id
			    AND rtrim(translate(encode(attempt.offer_digest, 'base64'), '+/', '-_'), '=') = report.offer_digest
			WHERE device.status = 'active'
			ORDER BY report.accepted_at DESC, report.deferral_id DESC
			LIMIT $1`, service.queryLimit(), result.AsOf)
		if err != nil {
			return err
		}
		defer rows.Close()
		// Reserve the envelope, including the encoder's newline. The default
		// Marshal escaping and a separator per row give a conservative size.
		bytesUsed := uint64(len(envelope) + 1)
		for rows.Next() {
			if uint64(len(result.Items)) == service.pageItems {
				result.Truncated = true
				break
			}
			var item UpgradeDeferral
			var deadline *int64
			if err := rows.Scan(&item.DeferralID, &item.DeviceID, &item.DeviceName, &item.PackageKind,
				&item.PackageIdentity, &item.TargetVersion, &item.State, &deadline, &item.DeadlineDisposition,
				&item.DeferralCount, &item.AcceptedAt, &item.OfferLeaseElapsed); err != nil {
				return err
			}
			if deadline != nil {
				if *deadline < 0 || *deadline > int64(protocol.MaximumUnixSeconds) {
					return ErrUnavailable
				}
				value := time.Unix(*deadline, 0).UTC()
				item.DeadlineAt = &value
			}
			item.BlockingProcessEvidence = blockingProcessEvidence(item.State)
			item.AcceptedAt = item.AcceptedAt.UTC()
			raw, err := json.Marshal(item)
			if err != nil {
				return err
			}
			bytesUsed += uint64(len(raw) + 1)
			if bytesUsed > service.responseBytes {
				result.Truncated = true
				break
			}
			result.Items = append(result.Items, item)
		}
		return rows.Err()
	})
	if err != nil {
		return UpgradeDeferralPage{}, classify(err)
	}
	return result, nil
}

// Only these accepted states prove a non-empty blocker set or a detector
// failure. The projection retains neither blocker identities nor the observed
// count, and the historical deferral count cannot fill in either fact.
func blockingProcessEvidence(state protocol.StateV1) string {
	switch state {
	case protocol.StateV1DeferredBlockingProcess, protocol.StateV1NotificationGrace:
		return "present"
	case protocol.StateV1DetectionUnavailable, protocol.StateV1DeadlineBlockedDetectionUnavailable:
		return "detection-unavailable"
	default:
		return "not-known"
	}
}

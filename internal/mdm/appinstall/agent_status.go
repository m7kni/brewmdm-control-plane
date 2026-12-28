package appinstall

import (
	"context"
	"errors"
	"math"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/statusfacts"
	storepkg "github.com/m7kni/brewmdm-control-plane/internal/store"
)

// AgentPackageStatus separates operator intent from device-reported receipt evidence.
// InstalledVersion is the installer's reported version, not app inventory.
type AgentPackageStatus struct {
	DeliveryID                string     `json:"deliveryId"`
	DeclarationIdentifier     string     `json:"declarationIdentifier"`
	RequestedBundleIdentifier string     `json:"requestedBundleIdentifier"`
	DeclaredVersion           string     `json:"declaredVersion"`
	IntentCurrent             bool       `json:"intentCurrent"`
	IntentState               string     `json:"intentState"`
	Observation               string     `json:"observation"`
	PackageIdentifier         *string    `json:"packageIdentifier"`
	PackageState              *string    `json:"packageState"`
	InstalledVersion          *string    `json:"installedVersion"`
	ObservedAt                *time.Time `json:"observedAt"`
	ReportID                  *string    `json:"reportId"`
	requestedAt               time.Time
}

// ReadAgentPackages runs inside the caller's authorized, consistent read transaction.
// Association uses Apple's declaration-identifier contract, never the requested
// bundle identifier (which is operator intent, not verified package-file identity).
// Source: https://developer.apple.com/documentation/devicemanagement/installing-packages
func ReadAgentPackages(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID, maximum uint64) ([]AgentPackageStatus, bool, error) {
	if maximum == 0 || maximum >= math.MaxInt32 {
		return nil, false, errors.New("invalid agent status read budget")
	}
	rows, err := tx.Query(ctx, agentPackageIntentSQL+`
 ORDER BY intent_current DESC, delivery.requested_at DESC, delivery.id DESC LIMIT $2`, enrolment, int64(maximum)+1)
	if err != nil {
		return nil, false, err
	}
	result := []AgentPackageStatus{}
	for rows.Next() {
		var item AgentPackageStatus
		if err := item.scan(rows); err != nil {
			rows.Close()
			return nil, false, err
		}
		result = append(result, item)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return nil, false, err
	}
	truncated := uint64(len(result)) > maximum
	if truncated {
		result = result[:maximum]
	}
	if len(result) != 0 && result[0].IntentCurrent {
		if err := readAgentPackageObservations(ctx, tx, enrolment, result); err != nil {
			return nil, false, err
		}
	}
	return result, truncated, nil
}

const agentPackageIntentSQL = `SELECT delivery.id, declaration.identifier, delivery.bundle_identifier,
 delivery.expected_version, delivery.requested_at, (delivery.superseded_at IS NULL AND enrolment.enabled AND NOT enrolment.checked_out AND
 COALESCE(delivery.authentication_generation=device.authentication_generation,false)) AS intent_current, delivery.superseded_at IS NOT NULL
 FROM mdm_agent_package_deliveries delivery
 JOIN mdm_enrolments enrolment ON enrolment.id=delivery.enrolment_id
 LEFT JOIN mdm_devices device ON device.device_channel_id=enrolment.device_channel_id
 JOIN mdm_declarations declaration ON declaration.id=delivery.declaration_id
 WHERE delivery.enrolment_id=$1 AND delivery.route='declaration'
 AND declaration.origin='agent_package' AND declaration.declaration_type='com.apple.configuration.package'`

// ReadSelectedAgentPackage reads declaration status for a delivery already
// selected by setup progress in the caller's authorised read transaction.
// A delivery outside that enrolment or declaration route has no status here.
func ReadSelectedAgentPackage(ctx context.Context, tx pgx.Tx, delivery, enrolment uuid.UUID) (*AgentPackageStatus, error) {
	result := make([]AgentPackageStatus, 1)
	item := &result[0]
	err := item.scan(tx.QueryRow(ctx, agentPackageIntentSQL+` AND delivery.id=$2`, enrolment, delivery))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if item.IntentCurrent {
		if err := readAgentPackageObservations(ctx, tx, enrolment, result); err != nil {
			return nil, err
		}
	}
	return item, nil
}

func (item *AgentPackageStatus) scan(row pgx.Row) error {
	var replaced bool
	if err := row.Scan(&item.DeliveryID, &item.DeclarationIdentifier, &item.RequestedBundleIdentifier, &item.DeclaredVersion, &item.requestedAt, &item.IntentCurrent, &replaced); err != nil {
		return err
	}
	item.Observation = "unknown"
	switch {
	case replaced:
		item.IntentState = "replaced"
	case item.IntentCurrent:
		item.IntentState = "current"
	default:
		item.IntentState = "historical"
	}
	return nil
}

func readAgentPackageObservations(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID, result []AgentPackageStatus) error {
	document, available, err := statusfacts.ReadEnrolmentWithAvailability(ctx, tx, enrolment)
	if err != nil {
		return err
	}
	if !available {
		return nil
	}
	for _, item := range document.Items {
		if item.StatusItem != "package.list" {
			continue
		}
		if item.State == "unreported" {
			return nil
		}
		if item.State != "reported" && item.State != "partial" {
			for i := range result {
				target := &result[i]
				if !target.IntentCurrent {
					continue
				}
				target.Observation = "unavailable"
				if target.RequestedBundleIdentifier == productionAgentPackage+preparationSuffix {
					reported, err := item.InstalledWithEmptyRemoval(ctx, tx, enrolment, target.DeclarationIdentifier, target.RequestedBundleIdentifier, target.DeclaredVersion, target.requestedAt)
					if err != nil {
						return err
					}
					if reported != nil {
						target.observe(reported)
					}
				}
			}
			return nil
		}
		packages, err := item.PackageList()
		if err != nil {
			return err
		}
		// The server stamps each entry separately. A clock correction can
		// leave a future receipt in an otherwise current incremental list.
		now, err := storepkg.DatabaseNow(ctx, tx)
		if err != nil {
			return err
		}
		for i := range result {
			target := &result[i]
			if !target.IntentCurrent {
				continue
			}
			reported := packages.ForDeclaration(target.DeclarationIdentifier, target.requestedAt)
			if reported == nil || reported.ObservedAt.After(now) {
				continue
			}
			target.observe(reported)
		}
		return nil
	}
	return nil
}

func (target *AgentPackageStatus) observe(reported *statusfacts.PackageObservation) {
	target.Observation = "observed"
	target.PackageIdentifier = &reported.Identifier
	target.PackageState = reported.State
	target.ObservedAt = &reported.ObservedAt
	target.ReportID = &reported.ReportID
	target.InstalledVersion = reported.InstalledVersion()
}

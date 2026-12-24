package ownerread

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/adoption"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
)

// PackageAdoptionItem is one package the device's delivered policy requires
// and where it came from: adopted (already installed in the required tap and
// version window, taken under management without an install),
// platform-installed, absent, or a conflict waiting for an operator decision.
type PackageAdoptionItem struct {
	Kind               string    `json:"kind"`
	Identity           string    `json:"identity"`
	State              string    `json:"state"`
	Conflict           *string   `json:"conflict"`
	MinimumVersion     *string   `json:"minimumVersion"`
	ObservedVersions   []string  `json:"observedVersions"`
	ObservedTaps       []string  `json:"observedTaps"`
	InstallExecutionID *string   `json:"installExecutionId"`
	EffectiveRevision  uint64    `json:"effectiveRevision"`
	DecidedAt          time.Time `json:"decidedAt"`
	ConfirmedAt        time.Time `json:"confirmedAt"`
	Stale              bool      `json:"stale"`
}

type PackageAdoptionPage struct {
	DeviceID string                `json:"deviceId"`
	Items    []PackageAdoptionItem `json:"items"`
}

// PackageAdoption lists the device's required packages. The list is bounded by
// the delivered policy's required entries, which the fleet configuration limits
// already bound.
func (service *Service) PackageAdoption(ctx context.Context, session auth.Session, deviceID string) (PackageAdoptionPage, error) {
	id, err := canonicalUUID(deviceID)
	if err != nil {
		return PackageAdoptionPage{}, ErrInvalidInput
	}
	result := PackageAdoptionPage{DeviceID: id.String(), Items: []PackageAdoptionItem{}}
	err = service.withAuthorized(ctx, session, authz.FleetRead, func(tx pgx.Tx) error {
		if err := assertDevice(ctx, tx, id); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `
			SELECT decision.kind, decision.tap_key, decision.token, decision.state, decision.conflict, decision.minimum_version,
			       decision.observed_versions, decision.observed_taps, decision.install_execution_id, decision.effective_revision,
			       decision.decided_at, current.confirmed_collected_at, clock_timestamp()
			FROM homebrew_package_adoption_current AS current
			JOIN homebrew_package_adoption_decisions AS decision ON decision.id = current.decision_id AND decision.device_id = current.device_id
			WHERE current.device_id = $1
			ORDER BY decision.kind, decision.tap_key, decision.token`, id)
		if err != nil {
			return fmt.Errorf("list package adoption: %w", err)
		}
		defer rows.Close()
		for rows.Next() {
			var item PackageAdoptionItem
			var tap, token string
			var versions, taps []byte
			var execution *uuid.UUID
			var revision int64
			var now time.Time
			if err := rows.Scan(&item.Kind, &tap, &token, &item.State, &item.Conflict, &item.MinimumVersion, &versions, &taps, &execution, &revision, &item.DecidedAt, &item.ConfirmedAt, &now); err != nil {
				return err
			}
			if revision <= 0 || json.Unmarshal(versions, &item.ObservedVersions) != nil || json.Unmarshal(taps, &item.ObservedTaps) != nil {
				return ErrUnavailable
			}
			if execution != nil {
				value := execution.String()
				item.InstallExecutionID = &value
			}
			item.Identity = tap + "/" + token
			item.EffectiveRevision = uint64(revision)
			item.Stale = adoption.Stale(item.ConfirmedAt, now)
			item.DecidedAt, item.ConfirmedAt = item.DecidedAt.UTC(), item.ConfirmedAt.UTC()
			result.Items = append(result.Items, item)
		}
		if err := rows.Err(); err != nil {
			return fmt.Errorf("iterate package adoption: %w", err)
		}
		return nil
	})
	if err != nil {
		return PackageAdoptionPage{}, classify(err)
	}
	return result, nil
}

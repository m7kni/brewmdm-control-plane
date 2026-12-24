package appsbooks

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

// Recorded states of one Apps and Books location registration.
const (
	// LocationRegistered has an active, unexpired credential.
	LocationRegistered = "registered"
	// LocationExpired has an active credential whose recorded expiry has passed.
	LocationExpired = "expired"
	// LocationIncomplete was admitted but has no active credential: the claim
	// may have taken effect at Apple.
	LocationIncomplete = "incomplete"
	// LocationQuarantined has custody withdrawn from use.
	LocationQuarantined = "quarantined"
)

// LocationsRead is the recorded registration state of every location. It calls
// nothing and opens no credential.
type LocationsRead struct {
	AsOf      time.Time      `json:"asOf"`
	Locations []LocationRead `json:"locations"`
}

// LocationRead is value-free: no token, token fingerprint or sealed record.
type LocationRead struct {
	UnitID      string     `json:"unitId"`
	LibraryUID  string     `json:"libraryUid"`
	DisplayName string     `json:"displayName"`
	State       string     `json:"state"`
	ExpiresAt   *time.Time `json:"expiresAt"`
}

// Locations reports the recorded registrations after reauthorizing FleetRead in
// one read-only repeatable-read snapshot. More locations than the owner page
// bound fails closed rather than truncating.
func (s *OwnerSetup) Locations(ctx context.Context, session auth.Session) (LocationsRead, error) {
	ctx, cancel := s.custody.operation(ctx)
	defer cancel()
	out := LocationsRead{Locations: []LocationRead{}}
	err := store.WithTx(ctx, s.custody.config.Pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		if tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&out.AsOf) != nil {
			return ErrCatalogueUnavailable
		}
		if err := auth.RequireActorCapabilityRead(ctx, tx, session, out.AsOf, authz.FleetRead); err != nil {
			if errors.Is(err, auth.ErrSessionUnavailable) {
				return ErrCatalogueForbidden
			}
			return ErrCatalogueUnavailable
		}
		rows, err := tx.Query(ctx, `SELECT COALESCE(u.id,i.unit_id)::text,COALESCE(u.library_uid,i.library_uid),
 COALESCE(NULLIF(u.mdm_info->>'displayName',''),u.library_uid,i.library_uid),
 CASE WHEN COALESCE(h.quarantined,false) THEN 'quarantined'
  WHEN h.credential_version IS NULL THEN 'incomplete'
  WHEN r.expires_at<=$2 THEN 'expired'
  ELSE 'registered' END,r.expires_at
 FROM mdm_apps_books_units u
 LEFT JOIN mdm_apps_books_custody_heads h ON h.unit_id=u.id
 LEFT JOIN mdm_apps_books_custody_records r ON r.id=h.credential_version AND r.unit_id=h.unit_id
 FULL JOIN (SELECT unit_id,library_uid FROM mdm_apps_books_registration_intents WHERE instance_id=$1) i ON i.unit_id=u.id
 WHERE i.unit_id IS NOT NULL OR h.credential_version IS NOT NULL OR h.quarantined
 ORDER BY 2,1 LIMIT $3`, s.custody.config.InstanceID, out.AsOf, s.maxUnits+1)
		if err != nil {
			return ErrCatalogueUnavailable
		}
		locations, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (LocationRead, error) {
			var location LocationRead
			err := row.Scan(&location.UnitID, &location.LibraryUID, &location.DisplayName, &location.State, &location.ExpiresAt)
			if location.ExpiresAt != nil {
				utc := location.ExpiresAt.UTC()
				location.ExpiresAt = &utc
			}
			return location, err
		})
		if err != nil || len(locations) > s.maxUnits {
			return ErrCatalogueUnavailable
		}
		out.Locations = append(out.Locations, locations...)
		return nil
	})
	if errors.Is(err, ErrCatalogueForbidden) {
		return LocationsRead{}, ErrCatalogueForbidden
	}
	if err != nil {
		return LocationsRead{}, ErrCatalogueUnavailable
	}
	out.AsOf = out.AsOf.UTC()
	return out, nil
}

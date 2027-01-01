package packagetaxonomy

import (
	"context"
	"errors"
	"sort"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

// OverrideCapability gates every operator write to a package's categories.
// An override is a fleet-configuration metadata write, so it uses the same
// capability as the other metadata writes (fleet.metadata.manage), not policy
// activation: expansion happens at activation, so an override never changes an
// already activated policy.
const OverrideCapability = authz.FleetMetadataManage

// OverrideChange is the receipt of one accepted change.
type OverrideChange struct {
	Package PackageRef
	Before  []string
	After   []string
	Cleared bool
}

// ErrUnclassified marks an installed package with no catalogue category record.
var ErrUnclassified = errors.New("installed package has no classification")

// ReadForOwner returns one package's automatic, corrected and effective tags
// under a fresh fleet.read check.
func (service *Service) ReadForOwner(ctx context.Context, session auth.Session, reference PackageRef) (Record, error) {
	if !validRef(reference) {
		return Record{}, ErrInvalidInput
	}
	var record Record
	err := service.authorized(ctx, session, func(tx pgx.Tx) error {
		var err error
		record, err = readRecord(ctx, tx, reference)
		if !errors.Is(err, ErrNotFound) {
			return err
		}
		var installed bool
		if err := tx.QueryRow(ctx, `
			SELECT EXISTS (
			    SELECT 1
			    FROM device_homebrew_inventory_current_packages AS package
			    JOIN managed_endpoints AS endpoint ON endpoint.id=package.device_id AND endpoint.status='active'
			    WHERE package.kind=$1 AND package.token=$3
			      AND COALESCE(NULLIF(package.tap_key,''), CASE WHEN package.kind='formula' THEN 'homebrew/core' ELSE 'homebrew/cask' END)=$2
			)`, reference.Kind, reference.TapKey, reference.Token).Scan(&installed); err != nil {
			return ErrUnavailable
		}
		if installed {
			return ErrUnclassified
		}
		return ErrNotFound
	})
	return record, err
}

// SetOverrideForOwner replaces a package's effective tags. The capability
// check, the write and the audit event share one transaction.
func (service *Service) SetOverrideForOwner(ctx context.Context, session auth.Session, reference PackageRef, tags []string) (OverrideChange, error) {
	if !validRef(reference) {
		return OverrideChange{}, ErrInvalidInput
	}
	normalized, err := normalizeTags(tags, true)
	if err != nil {
		return OverrideChange{}, err
	}
	return service.changeOverride(ctx, session, reference, normalized, false)
}

// ClearOverrideForOwner removes a package's correction so the automatic tags
// apply again.
func (service *Service) ClearOverrideForOwner(ctx context.Context, session auth.Session, reference PackageRef) (OverrideChange, error) {
	if !validRef(reference) {
		return OverrideChange{}, ErrInvalidInput
	}
	return service.changeOverride(ctx, session, reference, nil, true)
}

func (service *Service) changeOverride(ctx context.Context, session auth.Session, reference PackageRef, tags []string, clearing bool) (OverrideChange, error) {
	if service == nil || service.pool == nil || ctx == nil {
		return OverrideChange{}, ErrForbidden
	}
	delegated := session.AgentGrant != nil
	userID, userErr := canonicalid.Read(session.UserID)
	if userErr != nil {
		return OverrideChange{}, ErrForbidden
	}
	var sessionID uuid.UUID
	if !delegated {
		var sessionErr error
		sessionID, sessionErr = canonicalid.Read(session.ID)
		if session.Scope != authz.GeneralSession || sessionErr != nil {
			return OverrideChange{}, ErrForbidden
		}
	}
	var change OverrideChange
	err := store.WithTx(ctx, service.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return ErrUnavailable
		}
		// An admitted agent grant issued by an Owner is rechecked here, with
		// its token and issuer share-locked until commit. The audit event the
		// appender writes below is linked to that exact use; a package has no
		// UUID, so there is no separate resource link.
		var authErr error
		if delegated {
			authErr = auth.RequireAgentGrant(ctx, tx, session, OverrideCapability, true)
		} else {
			authErr = auth.RequireSessionCapability(ctx, tx, userID, sessionID, now, OverrideCapability)
		}
		if authErr != nil {
			if errors.Is(authErr, auth.ErrSessionUnavailable) {
				return ErrForbidden
			}
			return ErrUnavailable
		}
		// Lock the package in its own statement, then read the override in a
		// later one: under READ COMMITTED the second statement takes its snapshot
		// after any concurrent writer of this package has committed, so the
		// receipt and the audit event describe the state actually replaced.
		var automatic, operator []string
		err = tx.QueryRow(ctx, `SELECT automatic_tags FROM package_taxonomy_catalogue
			WHERE (package_kind,tap_key,token)=($1,$2,$3) FOR UPDATE`, reference.Kind, reference.TapKey, reference.Token).Scan(&automatic)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return ErrUnavailable
		}
		err = tx.QueryRow(ctx, `SELECT operator_tags FROM package_taxonomy_overrides
			WHERE (package_kind,tap_key,token)=($1,$2,$3)`, reference.Kind, reference.TapKey, reference.Token).Scan(&operator)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return ErrUnavailable
		}
		before := automatic
		if operator != nil {
			before = operator
		}
		after := tags
		if clearing {
			if operator == nil {
				return ErrNotFound
			}
			after = automatic
			if _, err := tx.Exec(ctx, `DELETE FROM package_taxonomy_overrides WHERE (package_kind,tap_key,token)=($1,$2,$3)`, reference.Kind, reference.TapKey, reference.Token); err != nil {
				return ErrUnavailable
			}
		} else if _, err := tx.Exec(ctx, `INSERT INTO package_taxonomy_overrides
			(package_kind,tap_key,token,operator_tags,updated_at)
			VALUES($1,$2,$3,$4,clock_timestamp())
			ON CONFLICT (package_kind,tap_key,token) DO UPDATE SET operator_tags=EXCLUDED.operator_tags,updated_at=EXCLUDED.updated_at`,
			reference.Kind, reference.TapKey, reference.Token, tags); err != nil {
			return ErrUnavailable
		}
		before, after = sortedCopy(before), sortedCopy(after)
		entry, err := audit.NewPackageTaxonomyOverrideChanged(audit.PackageTaxonomyOverrideFact{
			Actor: userID, Kind: reference.Kind, TapKey: reference.TapKey, Token: reference.Token,
			Before: before, After: after, Cleared: clearing, At: now.UTC().Truncate(time.Microsecond),
		})
		if err != nil {
			return ErrUnavailable
		}
		if err := audit.NewPostgresAppender().Append(ctx, tx, entry); err != nil {
			return ErrUnavailable
		}
		change = OverrideChange{Package: reference, Before: before, After: after, Cleared: clearing}
		return nil
	})
	if err != nil {
		if errors.Is(err, ErrForbidden) || errors.Is(err, ErrNotFound) || errors.Is(err, ErrInvalidInput) {
			return OverrideChange{}, err
		}
		return OverrideChange{}, ErrUnavailable
	}
	return change, nil
}

func sortedCopy(tags []string) []string {
	output := append([]string{}, tags...)
	sort.Strings(output)
	return output
}

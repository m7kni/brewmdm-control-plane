package appsbooks

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
)

// ErrRenewalLocationMismatch means Apple reported a different location for the
// uploaded token. No new claim was sent and no local credential was changed.
var ErrRenewalLocationMismatch = errors.New("replacement token is for another Apps and Books location")

// Renew replaces only the credential of an existing, non-quarantined location.
// It does not contact Apple with the old token or change the location's Apple
// claim.
func (s *OwnerSetup) Renew(ctx context.Context, session auth.Session, unitID uuid.UUID, token []byte) (LocationRegistration, error) {
	if unitID == uuid.Nil {
		return LocationRegistration{}, ErrInvalid
	}
	expiry, err := s.tokenExpiry(token)
	if err != nil {
		return LocationRegistration{}, err
	}
	unit, version, err := s.replaceToken(ctx, session, unitID, token, expiry)
	if err != nil {
		return LocationRegistration{}, err
	}
	result := LocationRegistration{UnitID: unit.ID, LibraryUID: unit.UID, AssetRefresh: "pending"}
	// Activation stands even if Apple cannot answer Get Assets now. The
	// reconciler uses the new active version on its next pass.
	if recorded, err := s.refresh(ctx, unitID, version); err == nil && recorded {
		result.AssetRefresh = "recorded"
	}
	return result, nil
}

func (s *OwnerSetup) replaceToken(ctx context.Context, session auth.Session, unitID uuid.UUID, token []byte, expiry time.Time) (Unit, uuid.UUID, error) {
	c := s.custody
	ctx, cancel := c.operation(ctx)
	defer cancel()
	var previous custodyHead
	var admittedAt time.Time
	err := c.stepUpTx(ctx, &session, func(tx pgx.Tx, now time.Time) error {
		if !expiry.After(now) {
			return ErrInvalid
		}
		head, err := lockCustody(ctx, tx, unitID)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrConflict
		}
		if err != nil {
			return err
		}
		if head.quarantined || !head.version.Valid {
			return ErrConflict
		}
		previous, admittedAt = head, now
		return nil
	})
	if err != nil {
		return Unit{}, uuid.Nil, err
	}
	// Verify the newly uploaded token by a read of Apple's Client Config.
	// Matching the stored library alone is not enough: the exact installation
	// claim must still be present so the catalogue's ownership checks can pass.
	client := NewClient(s.transport, nil)
	facts, err := client.readLocation(ctx, token)
	if err != nil {
		return Unit{}, uuid.Nil, ErrCustody
	}
	if facts.UID != previous.unit.UID {
		return Unit{}, uuid.Nil, ErrRenewalLocationMismatch
	}
	if owned, err := client.checkLocationClaim(facts, previous.unit); err != nil || !owned {
		return Unit{}, uuid.Nil, ErrOwnership
	}
	version, err := c.activateReplacement(ctx, session, previous, unitID, token, expiry, facts.ExpiresAt, admittedAt)
	return previous.unit, version, err
}

func (c *Custody) activateReplacement(ctx context.Context, session auth.Session, previous custodyHead, unitID uuid.UUID, token []byte, expiry, providerExpiry, admittedAt time.Time) (uuid.UUID, error) {
	candidateUntil, err := deadline(admittedAt, c.bounds.CustodyCandidateSeconds)
	if err != nil {
		return uuid.Nil, err
	}
	expiry = expiry.UTC().Truncate(time.Microsecond)
	providerExpiry = providerExpiry.UTC().Truncate(time.Microsecond)
	candidate := custodyBinding{
		FormatVersion: 1, RecordKind: "import-candidate", InstanceID: c.config.InstanceID, UnitID: unitID,
		LibraryUID: previous.unit.UID, RecordID: uuid.New(), MdmInfo: previous.unit.MdmInfo,
		ExpiresAt: earlier(candidateUntil, expiry), SupportedExpiry: &expiry, Material: token,
	}
	runtime := candidate
	runtime.RecordKind = "runtime-token"
	runtime.RecordID = uuid.New()
	runtime.SourceCandidate = &candidate.RecordID
	runtime.ExpiresAt = earlier(expiry, providerExpiry)
	candidateSeal, err := c.seal(ctx, candidate)
	if err != nil {
		return uuid.Nil, ErrCustody
	}
	runtimeSeal, err := c.seal(ctx, runtime)
	if err != nil {
		return uuid.Nil, ErrCustody
	}
	validUntil := earlier(candidate.ExpiresAt, runtime.ExpiresAt)
	actor := uuid.MustParse(session.UserID) // The admission above has checked this session.
	err = c.stepUpTx(ctx, &session, func(tx pgx.Tx, now time.Time) error {
		current, err := lockCustody(ctx, tx, unitID)
		if err != nil {
			return err
		}
		if current != previous || !validUntil.After(now) {
			return ErrConflict
		}
		if err := insertCustodyRecord(ctx, tx, candidate, current.revision, actor, candidateSeal, nil, nil); err != nil {
			return err
		}
		if err := insertCustodyRecord(ctx, tx, runtime, current.revision, actor, runtimeSeal, &providerExpiry, &now); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE mdm_apps_books_custody_heads SET revision=revision+1,credential_version=$2 WHERE unit_id=$1 AND revision=$3`, unitID, runtime.RecordID, current.revision); err != nil {
			return err
		}
		// Reuse the existing append-only custody audit. The actor, the new
		// version and its revision commit atomically with the new active head.
		if err := custodyEvent(ctx, tx, unitID, runtime.RecordID, actor, "activated"); err != nil {
			return err
		}
		return recordSetupResource(ctx, tx, session, unitID)
	}, func(_ pgx.Tx, now time.Time) error {
		if !validUntil.After(now) {
			return ErrConflict
		}
		return nil
	})
	return runtime.RecordID, err
}

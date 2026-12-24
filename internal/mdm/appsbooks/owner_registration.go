package appsbooks

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
)

func (s *OwnerSetup) claimAndActivate(ctx context.Context, session auth.Session, admit custodyAdmission, unit Unit, unitID uuid.UUID, name string, current locationContext, token []byte, expiry time.Time, recoverIncomplete bool) (uuid.UUID, error) {
	dispatchID := uuid.New()
	var admittedAt, providerExpiry time.Time
	var dispatched bool
	admitDispatch := func(write bool) error {
		err := s.custody.authorizedTx(ctx, &session, admit, func(tx pgx.Tx, now time.Time) error {
			admittedAt = now
			return s.admitRegistration(ctx, tx, session, unit, unitID, dispatchID, token, expiry, now, write, recoverIncomplete)
		})
		dispatched = write && err == nil
		return err
	}
	if recoverIncomplete {
		facts, err := s.verify(ctx, token, unit)
		if err != nil {
			return uuid.Nil, err
		}
		if err := admitDispatch(false); err != nil {
			return uuid.Nil, err
		}
		providerExpiry = facts.ExpiresAt
	} else {
		client := NewClient(s.transport, nil)
		facts, err := client.claimLocation(ctx, token, unit, current, admitDispatch)
		if err != nil {
			if dispatched {
				return uuid.Nil, ErrRegistrationIncomplete
			}
			return uuid.Nil, err
		}
		providerExpiry = facts.ExpiresAt
	}
	// Verification observes the admitted operation. It records the outcome
	// even when the original actor can no longer activate the local library.
	recordCtx, cancel := s.custody.operation(context.WithoutCancel(ctx))
	defer cancel()
	if err := s.custody.tx(recordCtx, nil, func(tx pgx.Tx, now time.Time) error {
		_, err := tx.Exec(recordCtx, `UPDATE mdm_apps_books_registration_dispatches SET provider_verified_at=$2 WHERE id=$1 AND provider_verified_at IS NULL`, dispatchID, now)
		return err
	}); err != nil {
		return uuid.Nil, errors.Join(ErrRegistrationIncomplete, err)
	}
	version, err := s.activateRegistration(ctx, session, admit, unit, unitID, dispatchID, name, token, expiry, providerExpiry, admittedAt)
	if err != nil {
		return uuid.Nil, errors.Join(ErrRegistrationIncomplete, err)
	}
	return version, nil
}

func (s *OwnerSetup) admitRegistration(ctx context.Context, tx pgx.Tx, session auth.Session, unit Unit, unitID, dispatchID uuid.UUID, token []byte, expiry, now time.Time, write, recoverIncomplete bool) error {
	if !expiry.After(now) {
		return ErrInvalid
	}
	hash := sha256.New()
	hash.Write([]byte("brewmdm.apps-books.registration-candidate\x00"))
	hash.Write(token)
	fingerprint := hash.Sum(nil)
	instanceID := s.custody.config.InstanceID
	if !recoverIncomplete {
		if _, err := tx.Exec(ctx, `INSERT INTO mdm_apps_books_registration_intents(unit_id,instance_id,library_uid,candidate_sha256)
			VALUES($1,$2,$3,$4) ON CONFLICT(unit_id) DO NOTHING`, unitID, instanceID, unit.UID, fingerprint); err != nil {
			return err
		}
	}
	previous, generation, err := lockRegistrationCandidate(ctx, tx, unitID, instanceID, unit.UID)
	if err != nil {
		return err
	}
	var replacement []byte
	if recoverIncomplete {
		var active bool
		err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM mdm_apps_books_custody_heads
			WHERE unit_id=$1 AND (credential_version IS NOT NULL OR quarantined OR revision<>0))`, unitID).Scan(&active)
		if err != nil {
			return err
		}
		if active {
			return ErrConflict
		}
		if subtle.ConstantTimeCompare(previous, fingerprint) != 1 {
			replacement = fingerprint
			generation++
		}
	} else if subtle.ConstantTimeCompare(previous, fingerprint) != 1 {
		return ErrConflict
	}
	operation := "verify"
	if write {
		operation = "claim"
		var inFlight bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM mdm_apps_books_registration_dispatches
			WHERE unit_id=$1 AND (provider_verified_at IS NOT NULL OR (operation='claim' AND admitted_at>$2)))`,
			unitID, now.Add(-time.Duration(s.custody.bounds.RequestSeconds)*time.Second)).Scan(&inFlight); err != nil {
			return err
		}
		if inFlight {
			return ErrConflict
		}
	}
	var use, browserSession *uuid.UUID
	if session.AgentGrant != nil {
		use = &session.AgentGrant.UseID
	} else {
		id := uuid.MustParse(session.ID)
		browserSession = &id
	}
	_, err = tx.Exec(ctx, `INSERT INTO mdm_apps_books_registration_dispatches
		(id,unit_id,actor_user_id,agent_use_id,browser_session_id,operation,admitted_at,candidate_generation,recovered_candidate_sha256)
		VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)`, dispatchID, unitID, uuid.MustParse(session.UserID), use, browserSession, operation, now, generation, replacement)
	return err
}

// lockRegistrationCandidate serializes a native recovery with activation and
// protects all dispatches against an obsolete candidate generation.
func lockRegistrationCandidate(ctx context.Context, tx pgx.Tx, unitID, instanceID uuid.UUID, libraryUID string) ([]byte, int64, error) {
	var original []byte
	err := tx.QueryRow(ctx, `SELECT candidate_sha256 FROM mdm_apps_books_registration_intents
		WHERE unit_id=$1 AND instance_id=$2 AND library_uid=$3 FOR UPDATE`, unitID, instanceID, libraryUID).Scan(&original)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, 0, ErrConflict
	}
	if err != nil {
		return nil, 0, err
	}
	var replacement []byte
	var generation int64
	err = tx.QueryRow(ctx, `SELECT recovered_candidate_sha256,candidate_generation FROM mdm_apps_books_registration_dispatches
		WHERE unit_id=$1 AND recovered_candidate_sha256 IS NOT NULL ORDER BY candidate_generation DESC LIMIT 1`, unitID).Scan(&replacement, &generation)
	if errors.Is(err, pgx.ErrNoRows) {
		return original, 0, nil
	}
	return replacement, generation, err
}

func (s *OwnerSetup) activateRegistration(ctx context.Context, session auth.Session, admit custodyAdmission, unit Unit, unitID, dispatchID uuid.UUID, name string, token []byte, expiry, providerExpiry, admittedAt time.Time) (uuid.UUID, error) {
	c := s.custody
	candidateUntil, err := deadline(admittedAt, c.bounds.CustodyCandidateSeconds)
	if err != nil {
		return uuid.Nil, err
	}
	expiry = expiry.UTC().Truncate(time.Microsecond)
	providerExpiry = providerExpiry.UTC().Truncate(time.Microsecond)
	candidate := custodyBinding{
		FormatVersion: 1, RecordKind: "import-candidate", InstanceID: c.config.InstanceID, UnitID: unitID,
		LibraryUID: unit.UID, RecordID: uuid.New(), MdmInfo: unit.MdmInfo,
		ExpiresAt: earlier(candidateUntil, expiry), SupportedExpiry: &expiry, Material: token,
	}
	runtime := candidate
	runtime.RecordKind = "runtime-token"
	runtime.RecordID = uuid.New()
	runtime.SourceCandidate = &candidate.RecordID
	runtime.ExpiresAt = earlier(expiry, providerExpiry)
	candidateSeal, err := c.seal(ctx, candidate)
	if err != nil {
		return uuid.Nil, err
	}
	runtimeSeal, err := c.seal(ctx, runtime)
	if err != nil {
		return uuid.Nil, err
	}
	validUntil := earlier(candidate.ExpiresAt, runtime.ExpiresAt)
	err = c.authorizedTx(ctx, &session, admit, func(tx pgx.Tx, now time.Time) error {
		_, generation, err := lockRegistrationCandidate(ctx, tx, unitID, c.config.InstanceID, unit.UID)
		if err != nil {
			return err
		}
		if err := registerUnitTx(ctx, tx, unit, name); err != nil {
			return err
		}
		head, err := lockCustody(ctx, tx, unitID)
		if err != nil {
			return err
		}
		if head.quarantined || head.version.Valid || head.revision != 0 || !validUntil.After(now) {
			return ErrConflict
		}
		var verifiedAt time.Time
		err = tx.QueryRow(ctx, `UPDATE mdm_apps_books_registration_dispatches SET activated_at=$3
			WHERE id=$1 AND unit_id=$2 AND provider_verified_at IS NOT NULL AND activated_at IS NULL AND candidate_generation=$4 RETURNING provider_verified_at`,
			dispatchID, unitID, now, generation).Scan(&verifiedAt)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrConflict
		}
		if err != nil {
			return err
		}
		actor := uuid.MustParse(session.UserID)
		if err := insertCustodyRecord(ctx, tx, candidate, head.revision, actor, candidateSeal, nil, nil); err != nil {
			return err
		}
		if err := insertCustodyRecord(ctx, tx, runtime, head.revision, actor, runtimeSeal, &providerExpiry, &verifiedAt); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE mdm_apps_books_custody_heads SET revision=revision+1,credential_version=$2 WHERE unit_id=$1 AND revision=$3`, unitID, runtime.RecordID, head.revision); err != nil {
			return err
		}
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

func recordSetupResource(ctx context.Context, tx pgx.Tx, session auth.Session, unitID uuid.UUID) error {
	if session.AgentGrant == nil {
		return nil
	}
	return auth.RecordAgentResource(ctx, tx, unitID.String())
}

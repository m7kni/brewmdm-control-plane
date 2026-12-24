// Package betaprogramme manages the ADE beta catalogue and private publication.
package betaprogramme

import (
	"context"
	"errors"
	"strings"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/ade"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/adesync"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

const (
	betaDeclarationClass           = "configuration"
	betaDeclarationType            = "com.apple.configuration.softwareupdate.settings"
	receiptImmutableConstraint     = "mdm_beta_private_publications_receipt_immutable"
	bindingRevisionMatchConstraint = "mdm_beta_revision_bindings_revision_match"
	bindingChoiceSerialConstraint  = "mdm_beta_revision_bindings_choice_serial_match"
	bindingImmutableConstraint     = "mdm_beta_revision_bindings_token_immutable"
)

var (
	// ErrNotCurrent means an exact choice, sealed record, assignment or revision no longer qualifies.
	ErrNotCurrent = errors.New("beta programme publication is not current")
	// ErrUnavailable means the publication outcome could not be established.
	ErrUnavailable = errors.New("beta programme publication unavailable")
)

// Candidate identifies an explicit choice and one exact sealed material record.
// These identifiers are expectations, not caller authority or proof of which
// credential Apple negotiated. No token or upstream response is accepted here.
type Candidate struct {
	ServerID          string
	CredentialVersion uuid.UUID
	ChoiceID          uuid.UUID
	MaterialID        uuid.UUID
}

// RevisionOffer identifies an explicit private beta publication candidate and
// the enrolled device generation and declaration identifier to bind or reoffer.
// When ExpectedRevisionID or ExpectedServerToken is set, the declaration's
// current revision must match it; otherwise reoffer is refused.
type RevisionOffer struct {
	Candidate
	EnrolmentID              uuid.UUID
	AuthenticationGeneration uuid.UUID
	DeclarationIdentifier    string
	ExpectedRevisionID       uuid.UUID
	ExpectedServerToken      string
}

// BoundRevision is the non-secret DDM revision reference produced by OfferRevision.
type BoundRevision struct {
	DeclarationID            uuid.UUID
	RevisionID               uuid.UUID
	ServerToken              string
	EnrolmentID              uuid.UUID
	AuthenticationGeneration uuid.UUID
	ChoiceID                 uuid.UUID
	MaterialID               uuid.UUID
	AssignmentReceiptID      uuid.UUID
}

// Publish records a private reference to sealed material for a current Mac ADE
// choice. It does not read or return token bytes, modify assignment, or grant
// enrolment authority. No serving or refresh caller is composed. A future
// consumer must revalidate currentness under its own publication/issuance fence;
// a committed reference is only evidence of the decision made here.
func Publish(ctx context.Context, pool *pgxpool.Pool, candidate Candidate) error {
	if pool == nil || !validCandidate(candidate) {
		return ErrNotCurrent
	}
	err := store.WithTx(ctx, pool, pgx.TxOptions{IsoLevel: pgx.ReadCommitted}, func(tx pgx.Tx) error {
		_, _, err := publishPublication(ctx, tx, candidate)
		return err
	})
	return mapPublicationError(err)
}

// OfferRevision publishes and binds one exact current beta publication to an
// immutable DDM declaration revision for the enrolled device's current
// authentication generation. Reoffering a stale credential, choice, assignment,
// generation or revision fails closed with ErrNotCurrent and leaves prior
// receipts and bindings unchanged.
func OfferRevision(ctx context.Context, pool *pgxpool.Pool, offer RevisionOffer) (BoundRevision, error) {
	if pool == nil || !validCandidate(offer.Candidate) ||
		offer.EnrolmentID == uuid.Nil || offer.AuthenticationGeneration == uuid.Nil ||
		!validDeclarationIdentifier(offer.DeclarationIdentifier) {
		return BoundRevision{}, ErrNotCurrent
	}
	var bound BoundRevision
	err := store.WithTx(ctx, pool, pgx.TxOptions{IsoLevel: pgx.ReadCommitted}, func(tx pgx.Tx) error {
		var txErr error
		bound, txErr = offerRevisionTx(ctx, tx, offer)
		return txErr
	})
	if err != nil {
		return BoundRevision{}, mapPublicationError(err)
	}
	return bound, nil
}

func validCandidate(candidate Candidate) bool {
	return candidate.ServerID != "" && candidate.CredentialVersion != uuid.Nil &&
		candidate.ChoiceID != uuid.Nil && candidate.MaterialID != uuid.Nil
}

func validDeclarationIdentifier(identifier string) bool {
	if identifier == "" || len(identifier) > 255 || strings.TrimSpace(identifier) != identifier {
		return false
	}
	for _, r := range identifier {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

func mapPublicationError(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, ErrNotCurrent):
		return ErrNotCurrent
	default:
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23514" {
			switch pgErr.ConstraintName {
			case receiptImmutableConstraint, bindingRevisionMatchConstraint, bindingChoiceSerialConstraint, bindingImmutableConstraint:
				return ErrNotCurrent
			}
		}
		// Never propagate SQL or provider detail from this private boundary.
		return ErrUnavailable
	}
}

// verifyCandidateHeld checks the exact publication under the earlier
// sync-state fence. Its helper allows a missing row; publication requires one.
func verifyCandidateHeld(ctx context.Context, tx pgx.Tx, candidate Candidate) (serial string, receipt uuid.UUID, err error) {
	version := candidate.CredentialVersion.String()
	var syncVersion string
	if err := tx.QueryRow(ctx, `SELECT credential_version FROM mdm_ade_sync_state
 WHERE server_id=$1 FOR SHARE`, candidate.ServerID).Scan(&syncVersion); err != nil {
		return "", uuid.Nil, refuseMissing(err)
	}
	if syncVersion != version {
		return "", uuid.Nil, ErrNotCurrent
	}
	var currentVersion string
	if err := tx.QueryRow(ctx, `SELECT secret_version_locator
 FROM mdm_instance_credentials
 WHERE credential_kind='ade-token' AND secret_reference=$1 AND server_uuid=$2
   AND secret_version_locator=$3 AND expires_at IS NOT NULL
 FOR SHARE`, ade.TokenCustodyReference, candidate.ServerID, version).Scan(&currentVersion); err != nil {
		return "", uuid.Nil, refuseMissing(err)
	}

	var profile, period, os string
	if err := tx.QueryRow(ctx, `SELECT serial_number, profile_uuid, seeding_period, operating_system
 FROM mdm_beta_publication_choices
 WHERE id=$1 AND server_id=$2 AND credential_revision=$3 AND policy_mode IN ('offer','require') AND active
 FOR SHARE`, candidate.ChoiceID, candidate.ServerID, candidate.CredentialVersion).Scan(&serial, &profile, &period, &os); err != nil {
		return "", uuid.Nil, refuseMissing(err)
	}
	var materialID uuid.UUID
	if err := tx.QueryRow(ctx, `SELECT id FROM mdm_beta_publication_material
 WHERE id=$1 AND server_id=$2 AND credential_revision=$3
   AND operating_system=$5 AND seeding_period=$4 AND withdrawn_at IS NULL
 FOR SHARE`, candidate.MaterialID, candidate.ServerID, candidate.CredentialVersion, period, os).Scan(&materialID); err != nil {
		return "", uuid.Nil, refuseMissing(err)
	}
	// A Mac profile does not make its assignee a Mac. Read positive provider
	// family evidence for this exact device under the same sync fence as the
	// assignment proof below. This is not a hardware identity assertion.
	var matches bool
	if err := tx.QueryRow(ctx, `SELECT COALESCE(($4='macOS' AND p.platform='macos' AND d.document->>'device_family'='Mac')
 OR ($4='iOS' AND ((p.platform='ios' AND d.document->>'device_family'='iPhone')
 OR (p.platform='ipados' AND d.document->>'device_family'='iPad'))),false)
 FROM mdm_ade_profiles p
 JOIN mdm_ade_devices d ON d.server_id=p.server_id AND d.document->>'profile_uuid'=p.profile_uuid
 WHERE p.server_id=$1 AND p.profile_uuid=$2 AND d.serial_number=$3
   AND d.document->>'serial_number'=$3 AND NOT d.deleted
 FOR SHARE OF p,d`, candidate.ServerID, profile, serial, os).Scan(&matches); err != nil {
		return "", uuid.Nil, refuseMissing(err)
	}
	if !matches {
		return "", uuid.Nil, ErrNotCurrent
	}
	binding := adesync.Binding{ServerID: candidate.ServerID, CredentialVersion: currentVersion}
	assignment, err := adesync.ReadBridgeAssignmentHeld(ctx, tx, binding, serial, profile)
	if errors.Is(err, adesync.ErrBridgeAssignmentUnproven) {
		return "", uuid.Nil, ErrNotCurrent
	}
	if err != nil {
		return "", uuid.Nil, err
	}
	receipt, err = canonicalid.Read(assignment.ReceiptID)
	if err != nil {
		return "", uuid.Nil, err
	}
	return serial, receipt, nil
}

func checkCredentialUnexpired(ctx context.Context, tx pgx.Tx) error {
	// Expiry is measured after all lock waits, even for an idempotent retry.
	var usable bool
	if err := tx.QueryRow(ctx, `SELECT expires_at > clock_timestamp() FROM mdm_instance_credentials
 WHERE credential_kind='ade-token'`).Scan(&usable); err != nil {
		return refuseMissing(err)
	}
	if !usable {
		return ErrNotCurrent
	}
	return nil
}

func publishPublication(ctx context.Context, tx pgx.Tx, candidate Candidate) (string, uuid.UUID, error) {
	if err := adesync.HoldBridgeAssignmentFence(ctx, tx, candidate.ServerID); err != nil {
		return "", uuid.Nil, err
	}
	serial, receipt, err := verifyCandidateHeld(ctx, tx, candidate)
	if err != nil {
		return "", uuid.Nil, err
	}
	if err := checkCredentialUnexpired(ctx, tx); err != nil {
		return "", uuid.Nil, err
	}
	return serial, receipt, recordPrivatePublication(ctx, tx, candidate, receipt)
}

func recordPrivatePublication(ctx context.Context, tx pgx.Tx, candidate Candidate, receipt uuid.UUID) error {
	insert := func() (pgconn.CommandTag, error) {
		return tx.Exec(ctx, `INSERT INTO mdm_beta_private_publications(choice_id, material_id, assignment_receipt_id)
 VALUES ($1,$2,$3) ON CONFLICT DO NOTHING`, candidate.ChoiceID, candidate.MaterialID, receipt)
	}
	result, err := insert()
	if err != nil || result.RowsAffected() != 0 {
		return err
	}
	// The unique index can see a winner that committed after the BEFORE
	// INSERT trigger took its snapshot. Run the same guarded insert in a
	// new READ COMMITTED statement so the trigger checks the winning receipt.
	_, err = insert()
	return err
}

func offerRevisionTx(ctx context.Context, tx pgx.Tx, offer RevisionOffer) (BoundRevision, error) {
	// Match the issued-identity and delivery order: sync-state fence, target
	// scope, then credential and publication rows, not credential before target.
	if err := adesync.HoldBridgeAssignmentFence(ctx, tx, offer.ServerID); err != nil {
		return BoundRevision{}, err
	}
	if _, err := mdmboundary.LockTargetMutationScope(ctx, tx, mdmboundary.TargetMutationPlan{
		EnrolmentIDs: []uuid.UUID{offer.EnrolmentID},
	}); err != nil {
		return BoundRevision{}, err
	}
	return BindChoiceHeld(ctx, tx, offer)
}

// BindChoiceHeld binds a choice in the author's transaction, after the ADE
// sync fence and enrolment mutation scope have been taken in that order.
func BindChoiceHeld(ctx context.Context, tx pgx.Tx, offer RevisionOffer) (BoundRevision, error) {
	serial, receipt, err := verifyCandidateHeld(ctx, tx, offer.Candidate)
	if err != nil {
		return BoundRevision{}, err
	}
	var matchesEnrolment bool
	if err := tx.QueryRow(ctx, `SELECT e.enabled AND NOT e.checked_out AND e.user_channel_id IS NULL
   AND e.ade AND d.authentication_generation=$2 AND d.serial_number=$3
 FROM mdm_enrolments e
 JOIN mdm_devices d USING (device_channel_id)
 WHERE e.id=$1`, offer.EnrolmentID, offer.AuthenticationGeneration, serial).Scan(&matchesEnrolment); err != nil {
		return BoundRevision{}, refuseMissing(err)
	}
	if !matchesEnrolment {
		return BoundRevision{}, ErrNotCurrent
	}
	if err := checkCredentialUnexpired(ctx, tx); err != nil {
		return BoundRevision{}, err
	}
	if err := recordPrivatePublication(ctx, tx, offer.Candidate, receipt); err != nil {
		return BoundRevision{}, err
	}

	reoffering := offer.ExpectedRevisionID != uuid.Nil || offer.ExpectedServerToken != ""
	var declarationID uuid.UUID
	var declClass, declType string
	var currentRevision *uuid.UUID
	err = tx.QueryRow(ctx, `SELECT id, declaration_class, declaration_type, current_revision_id
 FROM mdm_declarations
 WHERE identifier=$1
 FOR UPDATE`, offer.DeclarationIdentifier).Scan(&declarationID, &declClass, &declType, &currentRevision)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		if reoffering {
			return BoundRevision{}, ErrNotCurrent
		}
		declarationID = uuid.New()
		if _, err := tx.Exec(ctx, `INSERT INTO mdm_declarations(id, declaration_class, declaration_type, identifier)
 VALUES ($1,$2,$3,$4)`, declarationID, betaDeclarationClass, betaDeclarationType, offer.DeclarationIdentifier); err != nil {
			return BoundRevision{}, err
		}
	case err != nil:
		return BoundRevision{}, err
	default:
		if declClass != betaDeclarationClass || declType != betaDeclarationType {
			return BoundRevision{}, ErrNotCurrent
		}
		if reoffering {
			if currentRevision == nil || *currentRevision == uuid.Nil {
				return BoundRevision{}, ErrNotCurrent
			}
			var currentToken string
			if err := tx.QueryRow(ctx, `SELECT server_token FROM mdm_declaration_revisions
 WHERE id=$1 AND declaration_id=$2`, *currentRevision, declarationID).Scan(&currentToken); err != nil {
				return BoundRevision{}, refuseMissing(err)
			}
			if offer.ExpectedRevisionID != uuid.Nil && *currentRevision != offer.ExpectedRevisionID {
				return BoundRevision{}, ErrNotCurrent
			}
			if offer.ExpectedServerToken != "" && currentToken != offer.ExpectedServerToken {
				return BoundRevision{}, ErrNotCurrent
			}
		}
	}

	var revisionID uuid.UUID
	var serverToken string
	err = tx.QueryRow(ctx, `SELECT id, server_token FROM mdm_declaration_revisions
 WHERE declaration_id=$1 AND payload=jsonb_build_object('PrivateBetaMaterialToken', $2::text)`,
		declarationID, offer.MaterialID.String()).Scan(&revisionID, &serverToken)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		if reoffering {
			return BoundRevision{}, ErrNotCurrent
		}
		revisionID = uuid.New()
		if err := tx.QueryRow(ctx, `INSERT INTO mdm_declaration_revisions(id, declaration_id, payload)
 VALUES ($1,$2,jsonb_build_object('PrivateBetaMaterialToken', $3::text))
 RETURNING server_token`, revisionID, declarationID, offer.MaterialID.String()).Scan(&serverToken); err != nil {
			return BoundRevision{}, err
		}
		if _, err := tx.Exec(ctx, `UPDATE mdm_declarations SET current_revision_id=$1, updated_at=clock_timestamp()
 WHERE id=$2`, revisionID, declarationID); err != nil {
			return BoundRevision{}, err
		}
	case err != nil:
		return BoundRevision{}, err
	default:
		// Never resurrect a superseded revision when a newer revision is current.
		if currentRevision == nil || *currentRevision != revisionID {
			return BoundRevision{}, ErrNotCurrent
		}
		if offer.ExpectedRevisionID != uuid.Nil && revisionID != offer.ExpectedRevisionID {
			return BoundRevision{}, ErrNotCurrent
		}
		if offer.ExpectedServerToken != "" && serverToken != offer.ExpectedServerToken {
			return BoundRevision{}, ErrNotCurrent
		}
	}

	if _, err := tx.Exec(ctx, `INSERT INTO mdm_declaration_assignments(id, declaration_id, enrolment_id)
 VALUES ($1,$2,$3) ON CONFLICT (declaration_id, enrolment_id) DO NOTHING`,
		uuid.New(), declarationID, offer.EnrolmentID); err != nil {
		return BoundRevision{}, err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO mdm_beta_revision_bindings(
 revision_id, declaration_id, server_token, enrolment_id, authentication_generation,
 choice_id, material_id, assignment_receipt_id)
 VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
 ON CONFLICT (revision_id, enrolment_id, authentication_generation) DO NOTHING`,
		revisionID, declarationID, serverToken, offer.EnrolmentID, offer.AuthenticationGeneration,
		offer.ChoiceID, offer.MaterialID, receipt); err != nil {
		return BoundRevision{}, err
	}
	return BoundRevision{
		DeclarationID:            declarationID,
		RevisionID:               revisionID,
		ServerToken:              serverToken,
		EnrolmentID:              offer.EnrolmentID,
		AuthenticationGeneration: offer.AuthenticationGeneration,
		ChoiceID:                 offer.ChoiceID,
		MaterialID:               offer.MaterialID,
		AssignmentReceiptID:      receipt,
	}, nil
}

func refuseMissing(err error) error {
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotCurrent
	}
	return err
}

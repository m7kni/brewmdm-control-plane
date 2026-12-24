package accountdriven

import (
	"context"
	"errors"
	"fmt"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/oidc"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	bounds "github.com/m7kni/brewmdm-protocol/go/accountdriven"
)

var (
	errRefused     = errors.New("account-driven enrolment refused")
	errRateLimited = errors.New("account-driven enrolment rate limited")
)

type ceremonyRefusal struct {
	reason string
	actor  uuid.UUID
}

func (e ceremonyRefusal) Error() string { return fmt.Sprintf("%s: %s", errRefused, e.reason) }
func (e ceremonyRefusal) Unwrap() error { return errRefused }

func (h *Handler) challenge(ctx context.Context, proof requestProof, start [32]byte) error {
	return store.WithTx(ctx, h.Pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		if err := lockCeremonyAdmission(ctx, tx, globalCeremonyLock); err != nil {
			return err
		}
		if err := checkGlobalCeremonyAdmission(ctx, tx); err != nil {
			if errors.Is(err, errRateLimited) {
				return store.ExpectedRollback(err)
			}
			return err
		}
		_, err := tx.Exec(ctx, `
			INSERT INTO mdm_account_driven_ceremonies
				(state, mode, model_family, request_sha256, signer_sha256, anchor_sha256, start_sha256, expires_at)
			VALUES ('challenged', $1, $2, $3, $4, $5, $6, clock_timestamp() + make_interval(secs => $7))`,
			string(proof.Mode), string(proof.Family), proof.Body[:], proof.Signer[:], proof.Anchor[:], start[:],
			float64(bounds.AccountDrivenV1CeremonyLifetimeSeconds))
		return err
	})
}

func (h *Handler) start(ctx context.Context, ref, browser [32]byte, account string) (uuid.UUID, error) {
	var id uuid.UUID
	err := h.Pool.QueryRow(ctx, `
		UPDATE mdm_account_driven_ceremonies
		SET state = 'started', start_sha256 = NULL, browser_sha256 = $2, account = $3
		WHERE state = 'challenged' AND start_sha256 = $1 AND expires_at > clock_timestamp()
		RETURNING id`, ref[:], browser[:], account).Scan(&id)
	return id, ceremonyError(err, uuid.Nil)
}

func (h *Handler) authenticate(ctx context.Context, tx pgx.Tx, id uuid.UUID, browser, token [32]byte, identity oidc.EnrolmentIdentity) error {
	// A callback can extend the ceremony past its original expiry with a
	// fresh token. Serialize that transition with global admission so a new
	// challenge cannot fill its slot while the change is uncommitted.
	if err := lockCeremonyAdmission(ctx, tx, globalCeremonyLock); err != nil {
		return err
	}
	var mode Mode
	var account string
	if err := tx.QueryRow(ctx, `
		SELECT mode, account FROM mdm_account_driven_ceremonies
		WHERE id = $1 AND state = 'started' AND browser_sha256 = $2 AND expires_at > clock_timestamp()
		FOR UPDATE`, id, browser[:]).Scan(&mode, &account); err != nil {
		return ceremonyError(err, identity.UserID)
	}
	scimID, err := matchDirectoryAccount(ctx, tx, identity.IdentityID, identity.UserID, uuid.Nil, account)
	if err != nil {
		return err
	}
	if err := checkAccountCeremonyAdmission(ctx, tx, identity.IdentityID); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `
		UPDATE mdm_account_driven_ceremonies
		SET state = 'authenticated', oidc_identity_id = $2, user_id = $3, scim_identity_id = $4,
		    token_sha256 = $5, token_expires_at = clock_timestamp() + make_interval(secs => $6)
		WHERE id = $1`, id, identity.IdentityID, identity.UserID, scimID, token[:],
		float64(bounds.AccountDrivenV1TokenLifetimeSeconds)); err != nil {
		return ceremonyError(err, identity.UserID)
	}
	return appendCeremonyAudit(ctx, tx, identity.UserID, id, mode, false)
}

type redemptionGrant struct {
	id, identityID, userID, scimID uuid.UUID
	account                        string
}

func (h *Handler) redeem(ctx context.Context, proof requestProof, token [32]byte) ([]byte, error) {
	// Reject unknown tokens and mismatched signed requests before preparing
	// issuer material or taking the Owner invariant lock.
	var id uuid.UUID
	if err := h.Pool.QueryRow(ctx, `
		SELECT id FROM mdm_account_driven_ceremonies
		WHERE state = 'authenticated' AND token_sha256 = $1 AND token_expires_at > clock_timestamp()
		  AND request_sha256 = $2 AND signer_sha256 = $3 AND anchor_sha256 = $4
		  AND mode = $5 AND model_family = $6`,
		token[:], proof.Body[:], proof.Signer[:], proof.Anchor[:], string(proof.Mode), string(proof.Family)).Scan(&id); err != nil {
		return nil, ceremonyError(err, uuid.Nil)
	}
	issuer, err := h.preparedIssuer(ctx)
	if err != nil {
		return nil, err
	}
	var result []byte
	err = store.WithTx(ctx, h.Pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		if err := auth.AcquireOwnerInvariantLock(ctx, tx); err != nil {
			return err
		}
		grant, err := h.lockRedemptionGrant(ctx, tx, id, proof, token)
		if err != nil {
			if errors.Is(err, errRefused) {
				return store.ExpectedRollback(err)
			}
			return err
		}
		profile, challenge, rights, err := issuer.Issue(ctx, tx, string(proof.Family), string(proof.Mode), grant.account)
		if err != nil {
			return err
		}
		result = profile
		if err := settleRedemption(ctx, tx, grant, proof.Mode, challenge, rights); err != nil {
			if errors.Is(err, errRefused) {
				return store.ExpectedRollback(err)
			}
			return err
		}
		return nil
	})
	if err != nil {
		clear(result)
		return nil, err
	}
	return result, nil
}

func (h *Handler) lockRedemptionGrant(ctx context.Context, tx pgx.Tx, id uuid.UUID, proof requestProof, token [32]byte) (redemptionGrant, error) {
	grant := redemptionGrant{id: id}
	if err := tx.QueryRow(ctx, `
		SELECT oidc_identity_id, user_id, scim_identity_id, account FROM mdm_account_driven_ceremonies
		WHERE id = $1 AND state = 'authenticated' AND token_sha256 = $2 AND token_expires_at > clock_timestamp()
		  AND request_sha256 = $3 AND signer_sha256 = $4 AND anchor_sha256 = $5
		  AND mode = $6 AND model_family = $7
		FOR UPDATE`, id, token[:], proof.Body[:], proof.Signer[:], proof.Anchor[:], string(proof.Mode), string(proof.Family)).
		Scan(&grant.identityID, &grant.userID, &grant.scimID, &grant.account); err != nil {
		return redemptionGrant{}, ceremonyError(err, uuid.Nil)
	}

	var offer Offer
	var err error
	if h.OfferTx == nil {
		offer, err = h.Offer(ctx)
	} else {
		offer, err = h.OfferTx(ctx, h.Pool, tx)
	}
	if err != nil {
		return redemptionGrant{}, err
	}
	if mode, offered := offer.Select(string(proof.Family), true); !offered || mode != proof.Mode {
		return redemptionGrant{}, ceremonyRefusal{reason: "mode-off", actor: grant.userID}
	}

	if err := h.Provider.Recheck(ctx, tx, grant.identityID, grant.userID); err != nil {
		switch {
		case errors.Is(err, oidc.ErrAccountDrivenInactiveUser):
			return redemptionGrant{}, ceremonyRefusal{reason: "user-inactive", actor: grant.userID}
		case errors.Is(err, oidc.ErrAccountDrivenUnknownUser), errors.Is(err, oidc.ErrAccountDrivenAuthorityChanged):
			return redemptionGrant{}, ceremonyRefusal{reason: "user-unknown", actor: grant.userID}
		default:
			return redemptionGrant{}, err
		}
	}
	if _, err := matchDirectoryAccount(ctx, tx, grant.identityID, grant.userID, grant.scimID, grant.account); err != nil {
		return redemptionGrant{}, err
	}
	return grant, nil
}

func settleRedemption(ctx context.Context, tx pgx.Tx, grant redemptionGrant, mode Mode, challenge [32]byte, rights int64) error {
	if _, err := tx.Exec(ctx, `
		UPDATE mdm_account_driven_ceremonies
		SET state = 'redeemed', challenge_sha256 = $2
		WHERE id = $1`, grant.id, challenge[:]); err != nil {
		return ceremonyError(err, grant.userID)
	}
	kind := "declared-mask"
	if mode == ModeBYOD {
		kind = "fixed-user-enrollment"
	}
	if _, err := tx.Exec(ctx, `
		INSERT INTO mdm_account_driven_issuances
			(challenge_sha256, rights_kind, rights_mask, ceremony_id, mode, account, oidc_identity_id, user_id)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
		challenge[:], kind, rights, grant.id, string(mode), grant.account, grant.identityID, grant.userID); err != nil {
		return err
	}
	return appendCeremonyAudit(ctx, tx, grant.userID, grant.id, mode, true)
}

// Callers hold the Owner invariant lock from OIDC admission through commit.
// Match the exact SCIM row under the OIDC namespace, validating active
// directory and user state and a case-insensitive ASCII UPN.
func matchDirectoryAccount(ctx context.Context, tx pgx.Tx, identity, user, expectedSCIM uuid.UUID, account string) (uuid.UUID, error) {
	var id uuid.UUID
	var active, matches bool
	err := tx.QueryRow(ctx, `
		SELECT scim.id, scim.active AND ident.state = 'active' AND usr.state = 'active',
		       scim.user_name COLLATE "C" ~ '^[!-?A-~]+@[!-?A-~]+$'
		       AND lower(scim.user_name COLLATE "C") = $3
		FROM scim_identities scim
		JOIN oidc_identities ident ON ident.id = scim.oidc_identity_id
		  AND ident.user_id = scim.user_id AND ident.connection_id = scim.connection_id
		JOIN users usr ON usr.id = scim.user_id
		WHERE scim.oidc_identity_id = $1 AND scim.user_id = $2
		FOR SHARE OF scim`, identity, user, account).Scan(&id, &active, &matches)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return uuid.Nil, ceremonyRefusal{reason: "user-unknown", actor: user}
	case err != nil:
		return uuid.Nil, err
	case !active:
		return uuid.Nil, ceremonyRefusal{reason: "user-inactive", actor: user}
	case !matches || (expectedSCIM != uuid.Nil && expectedSCIM != id):
		return uuid.Nil, ceremonyRefusal{reason: "account-mismatch", actor: user}
	}
	return id, nil
}

func ceremonyError(err error, actor uuid.UUID) error {
	if errors.Is(err, pgx.ErrNoRows) {
		return ceremonyRefusal{reason: "expired", actor: actor}
	}
	var rejected *pgconn.PgError
	if errors.As(err, &rejected) && rejected.Code == "23514" {
		switch rejected.ConstraintName {
		case "mdm_account_driven_ceremonies_expiry_check":
			return ceremonyRefusal{reason: "expired", actor: actor}
		case "mdm_account_driven_ceremonies_account_match_check":
			return ceremonyRefusal{reason: "account-mismatch", actor: actor}
		}
	}
	return err
}

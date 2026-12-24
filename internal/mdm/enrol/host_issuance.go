package enrol

import (
	"context"
	"crypto/sha256"
	"time"

	"github.com/jackc/pgx/v5"
)

// IssueHostProfile reserves an initial challenge, signs once, and commits the
// challenge, rights and exact challenge-free template together. It returns the
// signed profile only after commit. The caller owns private file publication;
// a committed reservation that is not delivered expires normally.
func (store *PostgresIdentityStore) IssueHostProfile(ctx context.Context, config Config, rights int, signer ProfileSigner) ([]byte, error) {
	if store == nil || store.pool == nil || store.core != nil {
		return nil, ErrIdentityServiceUnavailable
	}
	var profile Profile
	err := pgx.BeginFunc(ctx, store.pool, func(tx pgx.Tx) error {
		var now time.Time
		if err := tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
			return err
		}
		issuance, lineage, err := ReserveProfileIssuance(ctx, tx, rights, now)
		if err != nil {
			return err
		}
		config.Issuance = issuance
		profile, err = Generate(ctx, config, signer)
		if err != nil {
			return err
		}
		if !VerifyProfile(profile, config.SigningChain, now) {
			return ErrReplacementRefused
		}
		if issuance.caChallenge != "" {
			// An external profile carries the CA's challenge, not the token,
			// in its SCEP payload. Retain the canonical shape instead.
			return RetainRenewalProfile(ctx, tx, lineage, config)
		}
		issued, ok := readRenewalArchive(profile.Payload)
		if !ok {
			return ErrReplacementRefused
		}
		defer clear(issued.challenge)
		if sha256.Sum256(issued.challenge) != lineage || issued.rights != rights {
			return ErrReplacementRefused
		}
		template, err := redactRenewalProfile(profile.Payload, issued)
		if err != nil {
			return err
		}
		defer clear(template)
		_, err = tx.Exec(ctx, `INSERT INTO mdm_identity_renewal_profiles(lineage_sha256,template) VALUES($1,$2)`, lineage[:], template)
		return err
	})
	clear(profile.Payload)
	if err != nil {
		clear(profile.Signed)
		return nil, ErrIdentityServiceUnavailable
	}
	return profile.Signed, nil
}

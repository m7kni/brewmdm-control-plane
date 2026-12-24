package customattribute

import (
	"bytes"
	"context"
	"errors"
	"slices"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// CheckDeclarationInputs holds the contributing ordinary rows through output
// commit. Call it after rendering, before the last signer check and Confirm.
// Recheck must use the ordinary resolver on the same locked subject and return
// false for movement; it must not substitute values into the staged output.
func (r *PublicationRead) CheckDeclarationInputs(ctx context.Context, tx pgx.Tx, enrolment, endpoint uuid.UUID, definitions []uuid.UUID, recheck func() (bool, error)) error {
	var adminIDs []string
	if !r.observed {
		return ErrUnavailable
	}
	if err := tx.QueryRow(ctx, `SELECT admin_definition_ids::text[] FROM custom_attribute_definition_sets WHERE revision=$1`, r.revision).Scan(&adminIDs); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return errPublicationMoved
		}
		return err
	}

	kind, subject := "enrolment", enrolment
	if endpoint != uuid.Nil {
		kind, subject = "endpoint", endpoint
		// The caller already holds its channel. Other-channel correlation and
		// endpoint lifecycle writers use the endpoint row barrier. Take it
		// without waiting before rechecking that the mapping is still unique.
		if err := lockDeclarationInput(tx.QueryRow(ctx, `SELECT 1 FROM managed_endpoints WHERE id=$1 FOR SHARE NOWAIT`, endpoint)); err != nil {
			return err
		}
	}

	ids := slices.Clone(definitions)
	slices.SortFunc(ids, func(a, b uuid.UUID) int { return bytes.Compare(a[:], b[:]) })
	reported := false
	for _, id := range slices.Compact(ids) {
		if slices.Contains(adminIDs, id.String()) {
			if err := lockDeclarationInput(tx.QueryRow(ctx, `SELECT 1 FROM custom_attribute_admin_values
WHERE subject_kind=$1 AND subject_id=$2 AND definition_id=$3 FOR SHARE NOWAIT`, kind, subject, id)); err != nil {
				return err
			}
			continue
		}
		if endpoint == uuid.Nil {
			return errPublicationMoved
		}
		reported = true
		if err := lockDeclarationInput(tx.QueryRow(ctx, `SELECT 1 FROM custom_attribute_values
WHERE device_id=$1 AND definition_id=$2 AND source='agent' FOR SHARE NOWAIT`, endpoint, id)); err != nil {
			return err
		}
	}
	if reported {
		if err := lockDeclarationInput(tx.QueryRow(ctx, `SELECT 1 FROM custom_attribute_reports WHERE device_id=$1 FOR SHARE NOWAIT`, endpoint)); err != nil {
			return err
		}
	}
	matches, err := recheck()
	if err != nil {
		return err
	}
	if !matches {
		return errPublicationMoved
	}
	return nil
}

func lockDeclarationInput(row pgx.Row) error {
	var present int
	err := row.Scan(&present)
	var pgErr *pgconn.PgError
	if errors.Is(err, pgx.ErrNoRows) || errors.As(err, &pgErr) && pgErr.Code == "55P03" {
		return errPublicationMoved
	}
	return err
}

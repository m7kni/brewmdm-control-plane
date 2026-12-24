package groups

import (
	"context"
	"slices"

	"github.com/jackc/pgx/v5"
)

// Rule evaluation reads wave device lists only (inventory_facts.go). The waves
// themselves are read here, to offer them and to check what a rule names. A
// wave is never deleted, so a saved reference cannot dangle.

func migrationWaveReferences(rule Rule) []string {
	var ids []string
	ruleUsesFact(rule, func(p Predicate) bool {
		if p.Fact == migrationWaveFact && !slices.Contains(ids, p.Value) {
			ids = append(ids, p.Value)
		}
		return false
	})
	return ids
}

func validateMigrationWaveReferences(ctx context.Context, tx pgx.Tx, rule Rule) error {
	ids := migrationWaveReferences(rule)
	if len(ids) == 0 {
		return nil
	}
	var missing bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM unnest($1::text[]) AS requested(id)
		WHERE NOT EXISTS (SELECT 1 FROM mdm_migration_waves AS wave WHERE wave.id=requested.id::uuid))`, ids).Scan(&missing); err != nil {
		return ErrUnavailable
	}
	if missing {
		return ErrNotFound
	}
	return nil
}

func migrationWaveChoices(ctx context.Context, tx pgx.Tx) ([]PredicateChoice, error) {
	rows, err := tx.Query(ctx, `SELECT id::text,name || CASE WHEN closed_at IS NULL THEN '' ELSE ' (closed)' END
		FROM mdm_migration_waves ORDER BY closed_at IS NOT NULL,lower(name),id`)
	if err != nil {
		return nil, ErrUnavailable
	}
	choices, err := pgx.CollectRows(rows, pgx.RowToStructByPos[PredicateChoice])
	if err != nil {
		return nil, ErrUnavailable
	}
	return choices, nil
}

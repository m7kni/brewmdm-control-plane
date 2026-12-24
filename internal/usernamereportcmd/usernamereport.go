// Package usernamereportcmd implements the read-only report of stored user
// display names that the actor name rule now refuses.
package usernamereportcmd

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strconv"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/actorname"
)

// Run writes one line per finding and nothing else. It never writes a display
// name: only the user id, where the name came from and a fixed reason. Having
// findings is not an error; only a failure to produce the report is. Nothing is
// renamed, cleared or rewritten. A listed SCIM name is replaced by the next
// identity provider update, which strips the characters; a listed
// owner-maintained name is repaired by an owner setting a new name or clearing it.
//
//	refused user=<id> source="<scim|owner-maintained>" reason="<fixed reason>"
func Run(ctx context.Context, pool *pgxpool.Pool, stdout io.Writer) error {
	if pool == nil || stdout == nil {
		return errors.New("user display name report requires a database and an output")
	}
	tx, err := pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return errors.New("user display name report could not start")
	}
	defer func() { _ = tx.Rollback(ctx) }()
	rows, err := tx.Query(ctx, `SELECT id, display_name_source, display_name FROM users WHERE display_name IS NOT NULL ORDER BY id`)
	if err != nil {
		return errors.New("user display name report could not read users")
	}
	defer rows.Close()
	for rows.Next() {
		var (
			id     uuid.UUID
			source *string
			name   string
		)
		if err := rows.Scan(&id, &source, &name); err != nil {
			return errors.New("user display name report could not read a user")
		}
		reason := actorname.Refusal(name)
		if reason == "" {
			continue
		}
		origin := "unknown"
		if source != nil {
			origin = *source
		}
		if _, err := fmt.Fprintf(stdout, "refused user=%s source=%s reason=%s\n", id, strconv.Quote(origin), strconv.Quote(reason)); err != nil {
			return err
		}
	}
	if err := rows.Err(); err != nil {
		return errors.New("user display name report could not finish reading users")
	}
	return nil
}

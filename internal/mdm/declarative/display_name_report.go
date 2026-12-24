package declarative

import (
	"context"
	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	storepkg "github.com/m7kni/brewmdm-control-plane/internal/store"
)

// StoredDisplayNameRefusal is one stored declaration display name that save and
// rename validation would now refuse. Reason is one of the fixed DisplayName
// constants; the name itself is never part of the finding.
type StoredDisplayNameRefusal struct {
	DeclarationID uuid.UUID
	Identifier    string
	Reason        string
}

// DisplayNameReport is the read-only result of ReportDisplayNameRefusals.
type DisplayNameReport struct {
	Refusals []StoredDisplayNameRefusal
}

// ReportDisplayNameRefusals lists every declaration whose stored display name
// DisplayNameRefusal now refuses, ordered by identifier. It only reads: nothing
// is renamed, cleared or rewritten. Renaming or clearing a listed declaration
// through the rename route repairs it.
func (engine *PostgresEngine) ReportDisplayNameRefusals(ctx context.Context) (DisplayNameReport, error) {
	if engine == nil || engine.pool == nil {
		return DisplayNameReport{}, errors.New("declarative engine is unavailable")
	}
	limits, err := adminapi.LimitsV1()
	if err != nil {
		return DisplayNameReport{}, errors.New("declaration display name bound is unavailable")
	}
	var report DisplayNameReport
	err = storepkg.WithTx(ctx, engine.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		report = DisplayNameReport{}
		rows, err := tx.Query(ctx, `SELECT id, identifier, display_name FROM mdm_declarations WHERE display_name IS NOT NULL ORDER BY identifier, id`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var (
				id         uuid.UUID
				identifier string
				name       string
			)
			if err := rows.Scan(&id, &identifier, &name); err != nil {
				return err
			}
			if reason := DisplayNameRefusal(name, limits.DeclarationDisplayNameUTF8Bytes); reason != "" {
				report.Refusals = append(report.Refusals, StoredDisplayNameRefusal{DeclarationID: id, Identifier: identifier, Reason: reason})
			}
		}
		return rows.Err()
	})
	return report, err
}

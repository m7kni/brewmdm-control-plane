// Package validationtarget maps the canonical persisted target without authorization or derivation.
package validationtarget

import (
	"context"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
)

func Read(ctx context.Context, queries *mdmdb.Queries, enrolmentID uuid.UUID) (schema.Target, error) {
	row, err := queries.GetMDMValidationTarget(ctx, pgtype.UUID{Bytes: enrolmentID, Valid: true})
	if err != nil {
		return schema.Target{}, err
	}
	return schema.Target{OS: row.OperatingSystem, OSVersion: row.OsVersion, BuildVersion: row.BuildVersion, Channel: row.Channel, Enrollment: row.Enrollment, Scope: row.Scope, Platform: row.Platform.String, ModelFamily: row.ModelFamily.String, SupervisionKnown: row.SupervisionKnown, Supervised: row.Supervised, ADE: row.Ade, SharedIPad: row.SharedIpad}, nil
}

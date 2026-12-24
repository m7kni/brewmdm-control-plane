package declarative

import (
	"context"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/validationtarget"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
)

func (p StatusProjection) touchesReleaseTarget() bool {
	if p.FullReport || len(p.modelTargetErrors) != 0 {
		return true
	}
	for _, item := range p.Items {
		if targetModelPath(item.Name) {
			return true
		}
	}
	return false
}

// Project battery ship mode only after the report's ordinary OS facts
// have been applied and accepted as the current version of this device.
func applyBatteryStatus(ctx context.Context, queries *mdmdb.Queries, enrolmentID, reportID pgtype.UUID, observedAt pgtype.Timestamptz, p StatusProjection) error {
	for _, fact := range p.Facts {
		if fact.Path != schema.BatteryShipModeStatus {
			continue
		}
		target, err := validationtarget.Read(ctx, queries, uuid.UUID(enrolmentID.Bytes))
		if err != nil {
			return err
		}
		if schema.Validate(schema.FamilyStatusItem, fact.Path, target) != nil {
			return nil
		}
		raw, present := p.CapabilityFact()
		if !present {
			raw, err = queries.GetMDMEnrolmentDeclarativeCapabilities(ctx, enrolmentID)
			if err != nil {
				return err
			}
		}
		if !ParseClientCapabilities(raw).PermitsStatusItem(fact.Path) {
			return nil
		}
		return queries.InsertMDMDeclarationStatusFact(ctx, mdmdb.InsertMDMDeclarationStatusFactParams{
			EnrolmentID: enrolmentID, StatusItem: fact.Path, Path: fact.Path, Value: fact.Value, ReportID: reportID, ObservedAt: observedAt,
		})
	}
	return nil
}

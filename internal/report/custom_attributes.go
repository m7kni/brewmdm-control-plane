package report

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/customattribute"
)

type attributeReportSessionKey struct{}

// resolveReportScope has already checked both reports.read and
// custom-attributes.read on one complete assignment in this snapshot.
func customAttributeReport(ctx context.Context, tx pgx.Tx, scope reportScope) (rowSource, error) {
	return func(emit func(Row) error) error {
		visit := func(item customattribute.InventoryReading) error {
			var lastError any
			if item.LastError != nil {
				lastError = *item.LastError
			}
			return emit(row("custom-attribute", "deviceID", item.DeviceID, "deviceName", item.DeviceName,
				"definitionId", item.DefinitionID, "attributeName", item.Name, "valueType", item.ValueType,
				"source", item.Source, "state", item.State, "value", item.Value, "masked", item.Masked,
				"observedAt", observationTime(item.ObservedAt), "lastAttemptAt", observationTime(item.LastAttemptAt), "lastError", lastError))
		}
		if scope.restricted {
			return customattribute.VisitReportedInventoryForScope(ctx, tx, scope.userID, scope.qualified, visit)
		}
		return customattribute.VisitReportedInventory(ctx, tx, visit)
	}, nil
}

func observationTime(at *time.Time) any {
	if at == nil {
		return nil
	}
	return at.UTC().Format(time.RFC3339Nano)
}

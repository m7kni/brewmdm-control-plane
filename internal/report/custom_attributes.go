package report

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/customattribute"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

type attributeReportSessionKey struct{}

// Check both existing read capabilities in the snapshot used for the report.
// Scheduling has no request actor and must not generate this report.
func customAttributeReport(ctx context.Context, tx pgx.Tx) (rowSource, error) {
	session, ok := ctx.Value(attributeReportSessionKey{}).(auth.Session)
	if !ok {
		return nil, auth.ErrSessionUnavailable
	}
	now, err := store.DatabaseNow(ctx, tx)
	if err != nil {
		return nil, err
	}
	if session.AgentGrant == nil {
		actor, err := auth.ResolveActorForSession(ctx, tx, session, now, authz.ReportsRead, auth.LockNone)
		if err != nil {
			return nil, err
		}
		decision, err := auth.Decide(ctx, tx, actor, auth.CapabilityOperation("report.custom-attributes", authz.ReportsRead, authz.CustomAttributesRead))
		if err != nil {
			return nil, err
		}
		if decision.Result != auth.Permit {
			return nil, auth.ErrSessionUnavailable
		}
	}
	if err := auth.RequireActorSecondaryRead(ctx, tx, session, now, authz.ReportsRead, authz.CustomAttributesRead, false); err != nil {
		return nil, err
	}
	return func(emit func(Row) error) error {
		return customattribute.VisitReportedInventory(ctx, tx, func(item customattribute.InventoryReading) error {
			var lastError any
			if item.LastError != nil {
				lastError = *item.LastError
			}
			return emit(row("custom-attribute", "deviceID", item.DeviceID, "deviceName", item.DeviceName,
				"definitionId", item.DefinitionID, "attributeName", item.Name, "valueType", item.ValueType,
				"source", item.Source, "state", item.State, "value", item.Value, "masked", item.Masked,
				"observedAt", observationTime(item.ObservedAt), "lastAttemptAt", observationTime(item.LastAttemptAt), "lastError", lastError))
		})
	}, nil
}

func observationTime(at *time.Time) any {
	if at == nil {
		return nil
	}
	return at.UTC().Format(time.RFC3339Nano)
}

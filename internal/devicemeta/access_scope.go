package devicemeta

import (
	"context"
	"slices"

	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/secrettarget"
)

const fieldDirectory = "directory"

// Return field names only. The console needs neither group IDs nor rule values.
func readOnlyFields(ctx context.Context, tx pgx.Tx, actor string, visible ...string) ([]string, error) {
	facts, err := secrettarget.AccessFacts(ctx, tx, actor)
	if err != nil {
		return nil, ErrUnavailable
	}
	var fields []string
	for _, pair := range []struct{ field, fact string }{
		{FieldAssetTag, "asset_tag"}, {FieldDepartment, "department"}, {FieldLocation, "location"},
		{FieldCustodian, "custodian"}, {FieldNotes, "notes"}, {FieldTags, "operator.tags"},
		{FieldPurchaseDate, "operator.purchase_date"}, {FieldSupplier, "operator.supplier"},
		{FieldOrderNumber, "operator.order_number"}, {FieldWarrantyEnd, "operator.warranty_end"},
		{FieldLeaseEnd, "operator.lease_end"}, {FieldPrice, "operator.price"},
	} {
		if facts[pair.fact] {
			fields = append(fields, pair.field)
		}
	}
	if facts[secrettarget.AssignedDirectoryGroupFact] || facts[secrettarget.AssignedDirectoryDepartmentFact] || facts[secrettarget.AssignedDirectoryTitleFact] {
		fields = append(fields, fieldDirectory)
	}
	if len(visible) > 0 {
		fields = slices.DeleteFunc(fields, func(field string) bool { return !slices.Contains(visible, field) })
	}
	return fields, nil
}

func requireEditable(ctx context.Context, tx pgx.Tx, actor string, changed ...string) error {
	fields, err := readOnlyFields(ctx, tx, actor)
	if err != nil {
		return err
	}
	for _, field := range changed {
		if slices.Contains(fields, field) {
			return ErrForbidden
		}
	}
	return nil
}

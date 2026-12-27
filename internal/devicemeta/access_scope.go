package devicemeta

import (
	"context"
	"errors"
	"slices"

	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/devicescope"
	"github.com/m7kni/brewmdm-control-plane/internal/groups/textpredicate"
	"github.com/m7kni/brewmdm-control-plane/internal/secrettarget"
	storepkg "github.com/m7kni/brewmdm-control-plane/internal/store"
)

const fieldDirectory = secrettarget.DirectoryLink

func requireEndpointScope(ctx context.Context, tx pgx.Tx, session auth.Session, deviceID, opKey string, capability authz.Capability) error {
	return requireEndpointsScope(ctx, tx, session, []string{deviceID}, opKey, capability)
}

func requireEndpointsScope(ctx context.Context, tx pgx.Tx, session auth.Session, deviceIDs []string, opKey string, capability authz.Capability) error {
	if len(deviceIDs) == 0 {
		return ErrInvalidInput
	}
	targets := make([]devicescope.Target, 0, len(deviceIDs))
	for _, deviceID := range deviceIDs {
		id, err := canonicalid.Read(deviceID)
		if err != nil {
			return ErrInvalidInput
		}
		targets = append(targets, devicescope.Target{Kind: devicescope.TargetEndpoint, ID: id})
	}
	now, err := storepkg.DatabaseNow(ctx, tx)
	if err != nil {
		return ErrUnavailable
	}
	actor, err := auth.ResolveActorForSession(ctx, tx, session, now, capability, auth.LockNone)
	if errors.Is(err, auth.ErrSessionUnavailable) {
		return ErrForbidden
	}
	if err != nil {
		return ErrUnavailable
	}
	decision, err := auth.Decide(ctx, tx, actor, auth.OperationFor(opKey, capability), targets...)
	if err != nil {
		return ErrUnavailable
	}
	if decision.Result == auth.Invisible {
		return ErrNotFound
	}
	if decision.Result != auth.Permit {
		return ErrForbidden
	}
	return nil
}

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
	if facts[fieldDirectory] {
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

// Group rules use the latest unredacted note, including its current
// revision. All note writers hold the endpoint row, including CSV imports.
// An earlier note is safe to redact. For the latest, compare every affected
// predicate with the note that would take its place. Unknown is distinct
// from false, including under negation.
func requireSafeRedaction(ctx context.Context, tx pgx.Tx, actor, device, note string) error {
	predicates, err := secrettarget.AccessPredicates(ctx, tx, actor, FieldNotes)
	if err != nil {
		return ErrUnavailable
	}
	if len(predicates) == 0 {
		return nil
	}
	var current string
	var next *string
	err = tx.QueryRow(ctx, `SELECT body,following FROM (
 SELECT e.id,r.body,lead(r.body) OVER (ORDER BY e.created_at DESC,e.id DESC) AS following,
 row_number() OVER (ORDER BY e.created_at DESC,e.id DESC) AS position
 FROM device_operator_note_entries e JOIN device_operator_note_revisions r
 ON r.entry_id=e.id AND r.revision_number=e.current_revision_number
 WHERE e.device_id=$1 AND e.redacted_at IS NULL
 ) ranked WHERE position=1 AND id=$2`, device, note).Scan(&current, &next)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return ErrUnavailable
	}
	if next == nil || *next == "" || current == "" {
		return ErrForbidden
	}
	for _, p := range predicates {
		before, known := textpredicate.Match(current, p.Op, p.Value)
		after, stillKnown := textpredicate.Match(*next, p.Op, p.Value)
		if !known || !stillKnown || before != after {
			return ErrForbidden
		}
	}
	return nil
}

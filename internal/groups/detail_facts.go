package groups

import (
	"context"
	"math/big"
	"slices"
	"strings"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/devicepurchase"
)

// deviceDetails are the operator details a rule can read. A detail nobody has
// set is unknown, so neither a predicate nor its negation matches on it.
type deviceDetails struct {
	AssetTag, Department, Location, Notes                      string
	PurchaseDate, Supplier, OrderNumber, WarrantyEnd, LeaseEnd string
	Price                                                      string
	// Tags are the device's tags, one per line. Unlike the other details, an
	// empty set is known: the device has no tags.
	Tags string
}

var purchasePredicateOptions = func() []PredicateOption {
	var options []PredicateOption
	for _, field := range []struct{ fact, label string }{
		{"operator.purchase_date", "Purchase date"}, {"operator.supplier", "Supplier"}, {"operator.order_number", "Order number"},
		{"operator.warranty_end", "Warranty end"}, {"operator.lease_end", "Lease end"}, {"operator.price", "Purchase price"},
	} {
		kind := purchaseDetailKind(field.fact)
		operators := textOperators
		if kind != "text" {
			operators = append(slices.Clone(equalityOperators), numericOperators...)
		}
		options = append(options, PredicateOption{Fact: field.fact, Operators: operators, Label: field.label, Category: "Purchasing", ValueKind: kind, Source: "Purchasing details set by an operator."})
	}
	return append(options, PredicateOption{Fact: tagsFact, Operators: []string{"contains", "not_contains"}, Label: "Tags", Category: "Device", ValueKind: "text", Source: "Free-form tags set by an operator. Contains matches one whole tag, ignoring case."})
}()

// tagsFact is the rule fact for a device's free-form tags.
const tagsFact = "operator.tags"

func purchaseDetailKind(fact string) string {
	switch fact {
	case "operator.purchase_date", "operator.warranty_end", "operator.lease_end":
		return "date"
	case "operator.supplier", "operator.order_number":
		return "text"
	case "operator.price":
		return "decimal"
	}
	return ""
}

func validDetailPredicate(predicate Predicate) bool {
	if predicate.Package != "" {
		return false
	}
	if predicate.Fact == tagsFact {
		return strings.TrimSpace(predicate.Value) == predicate.Value && !strings.ContainsAny(predicate.Value, "\r\n")
	}
	switch purchaseDetailKind(predicate.Fact) {
	case "date":
		return devicepurchase.ValidDate(predicate.Value)
	case "decimal":
		_, ok := devicepurchase.CanonicalPrice(predicate.Value)
		return ok
	}
	return true
}

func detailFact(fact string) bool {
	switch fact {
	case "asset_tag", "department", "location", "notes", tagsFact:
		return true
	}
	return purchaseDetailKind(fact) != ""
}

func matchDetailPredicate(predicate Predicate, details deviceDetails) matchResult {
	if predicate.Fact == tagsFact {
		held := false
		for tag := range strings.SplitSeq(details.Tags, "\n") {
			held = held || strings.EqualFold(tag, predicate.Value)
		}
		if held == (predicate.Op == "contains") {
			return matchTrue
		}
		return matchFalse
	}
	value := ""
	switch predicate.Fact {
	case "asset_tag":
		value = details.AssetTag
	case "department":
		value = details.Department
	case "location":
		value = details.Location
	case "notes":
		value = details.Notes
	case "operator.purchase_date":
		value = details.PurchaseDate
	case "operator.supplier":
		value = details.Supplier
	case "operator.order_number":
		value = details.OrderNumber
	case "operator.warranty_end":
		value = details.WarrantyEnd
	case "operator.lease_end":
		value = details.LeaseEnd
	case "operator.price":
		value = details.Price
	}
	if value == "" {
		return matchUnknown
	}
	switch purchaseDetailKind(predicate.Fact) {
	case "date":
		return compareOrdered(strings.Compare(value, predicate.Value), predicate.Op)
	case "decimal":
		left, leftOK := new(big.Rat).SetString(value)
		right, rightOK := new(big.Rat).SetString(predicate.Value)
		if !leftOK || !rightOK {
			return matchUnknown
		}
		return compareOrdered(left.Cmp(right), predicate.Op)
	case "text":
		return matchText(value, predicate)
	}
	matched := false
	switch predicate.Op {
	case "equals", "not_equals":
		matched = value == predicate.Value
	case "contains", "not_contains":
		matched = strings.Contains(strings.ToLower(value), strings.ToLower(predicate.Value))
	default:
		return matchExtendedText(value, predicate)
	}
	if predicate.Op == "not_equals" || predicate.Op == "not_contains" {
		matched = !matched
	}
	if matched {
		return matchTrue
	}
	return matchFalse
}

// readDeviceDetails returns the details of every active endpoint when the rule
// reads any of them.
func readDeviceDetails(ctx context.Context, tx pgx.Tx, rule Rule) (map[uuid.UUID]deviceDetails, error) {
	if !ruleUsesFact(rule, func(predicate Predicate) bool { return detailFact(predicate.Fact) }) {
		return nil, nil
	}
	purchase := ruleUsesFact(rule, func(predicate Predicate) bool { return purchaseDetailKind(predicate.Fact) != "" })
	notes := ruleUsesFact(rule, func(predicate Predicate) bool { return predicate.Fact == "notes" })
	tags := ruleUsesFact(rule, func(predicate Predicate) bool { return predicate.Fact == tagsFact })
	rows, err := tx.Query(ctx, `SELECT endpoint.id,COALESCE(details.asset_tag,''),COALESCE(details.department,''),COALESCE(details.location,''),
COALESCE(CASE WHEN $2 THEN (SELECT revision.body FROM device_operator_note_entries AS entry
 JOIN device_operator_note_revisions AS revision ON revision.entry_id=entry.id AND revision.revision_number=entry.current_revision_number
 WHERE entry.device_id=endpoint.id AND entry.redacted_at IS NULL ORDER BY entry.created_at DESC,entry.id DESC LIMIT 1) END,''),
COALESCE(CASE WHEN $1 THEN to_char(details.purchase_date::timestamp,'YYYY-MM-DD') END,''),
COALESCE(CASE WHEN $1 THEN details.supplier END,''),COALESCE(CASE WHEN $1 THEN details.order_number END,''),
COALESCE(CASE WHEN $1 THEN to_char(details.warranty_end::timestamp,'YYYY-MM-DD') END,''),
COALESCE(CASE WHEN $1 THEN to_char(details.lease_end::timestamp,'YYYY-MM-DD') END,''),
COALESCE(CASE WHEN $1 THEN trim_scale(details.purchase_price)::text END,''),
COALESCE(CASE WHEN $3 THEN array_to_string(details.tags,E'\n') END,'')
FROM managed_endpoints AS endpoint LEFT JOIN device_details AS details ON details.device_id=endpoint.id
WHERE endpoint.status='active'`, purchase, notes, tags)
	if err != nil {
		return nil, verdictReadFailure{cause: err}
	}
	defer rows.Close()
	result := map[uuid.UUID]deviceDetails{}
	for rows.Next() {
		var id uuid.UUID
		var details deviceDetails
		if err := rows.Scan(&id, &details.AssetTag, &details.Department, &details.Location, &details.Notes,
			&details.PurchaseDate, &details.Supplier, &details.OrderNumber, &details.WarrantyEnd, &details.LeaseEnd, &details.Price, &details.Tags); err != nil {
			return nil, verdictReadFailure{cause: err}
		}
		result[id] = details
	}
	if err := rows.Err(); err != nil {
		return nil, verdictReadFailure{cause: err}
	}
	return result, nil
}

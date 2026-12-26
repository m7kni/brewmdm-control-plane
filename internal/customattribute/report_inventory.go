package customattribute

import (
	"context"
	"encoding/json"
	"math"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auditexport"
)

// InventoryReading is a display projection of retained reported data, not a
// policy fact. A stale value can still be useful to an operator.
type InventoryReading struct {
	DeviceID, DeviceName, DefinitionID, Name, ValueType, Source string
	State                                                       string
	Value                                                       any
	Masked                                                      bool
	ObservedAt, LastAttemptAt                                   *time.Time
	LastError                                                   *string
}

// VisitReportedInventory calls visit for each row of the caller's authorised
// read snapshot, which visit must not use. It includes only current observed definitions, even when a Mac
// has no observation. It does not read script bodies or admin-set values.
func VisitReportedInventory(ctx context.Context, tx pgx.Tx, visit func(InventoryReading) error) error {
	return visitReportedInventory(ctx, tx, uuid.Nil, nil, false, visit)
}

// VisitReportedInventoryForScope restricts reported inventory rows to active
// Macs visible under the caller's qualifying assignments.
func VisitReportedInventoryForScope(ctx context.Context, tx pgx.Tx, userID uuid.UUID, qualified []uuid.UUID, visit func(InventoryReading) error) error {
	if userID == uuid.Nil || len(qualified) == 0 {
		return nil
	}
	return visitReportedInventory(ctx, tx, userID, qualified, true, visit)
}

func visitReportedInventory(ctx context.Context, tx pgx.Tx, userID uuid.UUID, qualified []uuid.UUID, scoped bool, visit func(InventoryReading) error) error {
	scopeCTE := ""
	scopeFilter := ""
	var args []any
	if scoped {
		scopeCTE = `, access_scope AS MATERIALIZED (
    SELECT fleet, group_id FROM public.access_rows($1::uuid, $2::uuid[], false, NULL::uuid[])
)`
		scopeFilter = ` AND (
    EXISTS (SELECT 1 FROM access_scope WHERE fleet)
    OR EXISTS (
        SELECT 1 FROM access_scope AS sc
        JOIN device_groups AS dg ON dg.id = sc.group_id
        JOIN device_group_memberships AS dm
            ON dm.group_id = dg.id AND dm.revision = dg.current_revision
        WHERE dm.endpoint_id = e.id
    )
)`
		args = []any{userID, qualified}
	}
	rows, err := tx.Query(ctx, `
WITH published AS (
    SELECT canonical_document, admin_definition_ids
    FROM custom_attribute_definition_sets ORDER BY revision DESC LIMIT 1
), definitions AS (
    SELECT d."definitionId"::uuid AS id, d.name, d."valueType" AS value_type
    FROM published
    CROSS JOIN LATERAL jsonb_to_recordset(convert_from(canonical_document, 'UTF8')::jsonb -> 'definitions')
        AS d("definitionId" text, name text, "valueType" text)
    WHERE NOT (d."definitionId"::uuid = ANY(admin_definition_ids))
), scripts AS (
    SELECT DISTINCT ON (s.definition_id) s.definition_id, s.revision, s.body IS NOT NULL AS active, s.created_at
    FROM custom_attribute_scripts s JOIN definitions d ON d.id=s.definition_id
    ORDER BY s.definition_id, s.revision DESC
)`+scopeCTE+`
SELECT e.id::text, e.name, d.id::text, d.name, d.value_type,
       COALESCE(v.source, CASE WHEN s.active THEN 'script' ELSE 'agent' END),
       CASE WHEN v.value_type=d.value_type THEN NULLIF(v.value, 'null'::jsonb) END,
       COALESCE(v.stale OR v.collected_at>v.accepted_at OR CASE WHEN v.source='script'
           THEN s.active IS NOT TRUE OR v.script_revision IS DISTINCT FROM s.revision
           ELSE s.active IS TRUE OR date_trunc('second',v.collected_at)<=s.created_at
                OR r.collected_at IS DISTINCT FROM v.collected_at OR r.collected_at>r.accepted_at END, false),
       v.collected_at, v.last_attempt_at, v.last_error
FROM managed_endpoints e CROSS JOIN definitions d
LEFT JOIN scripts s ON s.definition_id=d.id
LEFT JOIN custom_attribute_values v ON v.device_id=e.id AND v.definition_id=d.id
LEFT JOIN custom_attribute_reports r ON r.device_id=e.id
WHERE e.status='active' AND e.platform='macos'`+scopeFilter+`
ORDER BY e.id, d.id`, args...)
	if err != nil {
		return ErrUnavailable
	}
	defer rows.Close()
	for rows.Next() {
		var item InventoryReading
		var raw []byte
		var stale bool
		if err := rows.Scan(&item.DeviceID, &item.DeviceName, &item.DefinitionID, &item.Name, &item.ValueType, &item.Source,
			&raw, &stale, &item.ObservedAt, &item.LastAttemptAt, &item.LastError); err != nil {
			return ErrUnavailable
		}
		if item.LastError != nil && !slices.Contains(scriptFailures, *item.LastError) {
			return ErrUnavailable
		}
		if raw == nil {
			item.ObservedAt = nil
			item.State = "no-value"
			if item.LastError != nil {
				item.State = "failed"
			}
		} else {
			if json.Unmarshal(raw, &item.Value) != nil || !validInventoryValue(item.ValueType, item.Value) {
				return ErrUnavailable
			}
			item.State = "current"
			if stale {
				item.State = "stale"
			}
			// A failed script stamps the attempt source without replacing a
			// retained observation. Its earlier source is no longer stored.
			if item.LastError != nil {
				item.Source = "unknown"
			}
			if sensitiveInventoryLabel(item.Name, auditexport.ValueKind(item.Value)) {
				item.Masked, item.Value = true, nil
			}
		}
		if err := visit(item); err != nil {
			return err
		}
	}
	if rows.Err() != nil {
		return ErrUnavailable
	}
	return nil
}

// sensitiveInventoryLabel is the one masking decision for a report label. The
// JSON, CSV and preview all read the row it masks, so none can differ. A label
// is free text: every separator between its words (space, hyphen, underscore,
// dot, a typographic dash, a no-break or other space, a format character)
// gives the same answer, and only the label and its declared type decide.
func sensitiveInventoryLabel(name, kind string) bool {
	spaced, joined := inventoryLabelForms(name)
	return auditexport.SensitiveMember(spaced, kind) || auditexport.SensitiveMember(joined, kind)
}

// inventoryLabelForms returns the label with each run of separators as one
// underscore, which keeps word boundaries for the short-word rules, and with
// every separator removed, which lets a name split in two still meet the
// fragment rules.
func inventoryLabelForms(name string) (spaced, joined string) {
	var words, whole strings.Builder
	gap := false
	for _, r := range name {
		if inventorySeparator(r) {
			gap = words.Len() > 0
			continue
		}
		if gap {
			words.WriteByte('_')
			gap = false
		}
		words.WriteRune(r)
		whole.WriteRune(r)
	}
	return words.String(), whole.String()
}

// inventorySeparator covers space, hyphen, underscore, dot, the typographic
// dashes, the minus sign, every Unicode space (no-break included) and the
// control and format characters that can hide inside a typed name.
func inventorySeparator(r rune) bool {
	return r == '.' || r == 0x2212 || unicode.IsSpace(r) ||
		unicode.In(r, unicode.Pd, unicode.Pc, unicode.Cc, unicode.Cf)
}

func validInventoryValue(valueType string, value any) bool {
	switch valueType {
	case "boolean":
		_, ok := value.(bool)
		return ok
	case "integer":
		n, ok := value.(float64)
		return ok && n == math.Trunc(n)
	case "string", "date-time":
		_, ok := value.(string)
		return ok
	default:
		return false
	}
}

package statusfacts

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

// DeclarationEvidenceIdentifierChars is the existing Dashboard display bound.
const DeclarationEvidenceIdentifierChars = 128

// InvalidDeclarationEvidence is a device-reported DDM observation, not a policy
// verdict. FocusKey can compare observations but conveys no authority.
type InvalidDeclarationEvidence struct {
	Class      string    `json:"class"`
	Identifier string    `json:"identifier"`
	ObservedAt time.Time `json:"observedAt"`
	FocusKey   string    `json:"focusKey"`
}

// InvalidDeclarationRepresentative selects the existing Dashboard winner, or
// the same winner within one resolved enrolment's retained fact. The legacy
// label remains available even when that winner cannot support exact evidence.
// The caller must authorise fleet.read and confirm posture device eligibility
// in the same snapshot before exposing either the enrolment ID or evidence.
func InvalidDeclarationRepresentative(ctx context.Context, tx pgx.Tx, enrolment *uuid.UUID) (string, uuid.UUID, *InvalidDeclarationEvidence, error) {
	args := []any{DeclarationEvidenceIdentifierChars}
	if enrolment != nil {
		args = append(args, []uuid.UUID{*enrolment})
	}
	return scanInvalidDeclaration(tx.QueryRow(ctx, invalidDeclarationQuery(enrolment != nil), args...))
}

// InvalidDeclarationRepresentatives reads one focusable observation per enrolment
// in an authorised page. It uses the same ordering and ambiguity checks as detail.
func InvalidDeclarationRepresentatives(ctx context.Context, tx pgx.Tx, ids []uuid.UUID) (map[uuid.UUID]*InvalidDeclarationEvidence, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	rows, err := tx.Query(ctx, invalidDeclarationQuery(true), DeclarationEvidenceIdentifierChars, ids)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := make(map[uuid.UUID]*InvalidDeclarationEvidence, len(ids))
	for rows.Next() {
		_, id, item, err := scanInvalidDeclaration(rows)
		if err != nil {
			return nil, err
		}
		if item != nil {
			result[id] = item
		}
	}
	return result, rows.Err()
}

func invalidDeclarationQuery(scoped bool) string {
	scope := ` AND EXISTS (
        SELECT 1 FROM mdm_enrolments e WHERE e.id=facts.enrolment_id
          AND e.enabled AND NOT e.checked_out AND e.user_channel_id IS NULL
          AND NOT EXISTS (SELECT 1 FROM mdm_retirement_enrolments retired
            WHERE retired.enrolment_id=e.id AND NOT EXISTS (
               SELECT 1 FROM mdm_device_channel_reinstatements reinstated WHERE reinstated.retirement_id=retired.retirement_id))
    )`
	distinct := ""
	order := "facts.observed_at DESC, facts.enrolment_id, category.class_order, declaration.ordinal LIMIT 1"
	if scoped {
		// Only one retained fact exists for each (enrolment, path).
		scope = " AND facts.enrolment_id = ANY($2::uuid[])"
		distinct = "DISTINCT ON (facts.enrolment_id) "
		order = "facts.enrolment_id, facts.observed_at DESC, category.class_order, declaration.ordinal"
	}
	return `
WITH current_facts AS (
    SELECT facts.enrolment_id, facts.report_id, facts.observed_at, facts.value
    FROM mdm_declaration_status_facts AS facts
    WHERE facts.path = 'management.declarations'
      AND ` + UsableStatusFactPredicate("facts") + scope + `
), winner AS (
    SELECT ` + distinct + `facts.enrolment_id, facts.report_id, facts.observed_at, category.class,
           category.items, declaration.item
    FROM current_facts AS facts
    CROSS JOIN LATERAL (VALUES
        (1, 'activation', facts.value->'activations'),
        (2, 'configuration', facts.value->'configurations'),
        (3, 'asset', facts.value->'assets'),
        (4, 'management', facts.value->'management')
    ) AS category(class_order, class, items)
    CROSS JOIN LATERAL jsonb_array_elements(
        CASE WHEN jsonb_typeof(category.items) = 'array' THEN category.items ELSE '[]'::jsonb END
    ) WITH ORDINALITY AS declaration(item, ordinal)
    WHERE declaration.item->>'valid' = 'invalid'
      AND char_length(declaration.item->>'identifier') BETWEEN 1 AND $1
    ORDER BY ` + order + `
)
SELECT item->>'identifier', enrolment_id, report_id, observed_at, class,
       (jsonb_typeof(item->'identifier') = 'string'
        AND item->'valid' = '"invalid"'::jsonb
        AND (SELECT count(*) FROM jsonb_array_elements(items) AS entry(value)
             WHERE entry.value->'identifier' = winner.item->'identifier') = 1
        AND NOT EXISTS (SELECT 1 FROM mdm_retirement_enrolments retired
                        WHERE retired.enrolment_id = winner.enrolment_id
                          AND NOT EXISTS(SELECT 1 FROM mdm_device_channel_reinstatements reinstated WHERE reinstated.retirement_id=retired.retirement_id)))
FROM winner`
}

func scanInvalidDeclaration(row pgx.Row) (string, uuid.UUID, *InvalidDeclarationEvidence, error) {
	var identifier, class string
	var enrolmentID, reportID uuid.UUID
	var observedAt pgtype.Timestamptz
	var exact bool
	err := row.Scan(&identifier, &enrolmentID, &reportID, &observedAt, &class, &exact)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", uuid.Nil, nil, nil
	}
	if err != nil {
		return "", uuid.Nil, nil, err
	}
	if !exact || enrolmentID.Variant() != uuid.RFC4122 || enrolmentID.Version() < 1 || enrolmentID.Version() > 8 || reportID == uuid.Nil || !observedAt.Valid || observedAt.InfinityModifier != pgtype.Finite || observedAt.Time.IsZero() {
		return identifier, uuid.Nil, nil, nil
	}
	at := observedAt.Time.UTC()
	if at.Year() < 1 || at.Year() > 9999 {
		return identifier, uuid.Nil, nil, nil
	}
	tuple := []string{"brewmdm.ddm-invalid-observation/v1", enrolmentID.String(), reportID.String(), class, identifier, at.Format(time.RFC3339Nano)}
	var encoded []byte
	for _, part := range tuple {
		encoded = binary.BigEndian.AppendUint64(encoded, uint64(len(part)))
		encoded = append(encoded, part...)
	}
	key := sha256.Sum256(encoded)
	return identifier, enrolmentID, &InvalidDeclarationEvidence{Class: class, Identifier: identifier, ObservedAt: at, FocusKey: hex.EncodeToString(key[:])}, nil
}

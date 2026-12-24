package builderread

import (
	"context"
	"regexp"

	"github.com/jackc/pgx/v5"
)

// MaximumDependencies bounds each dependency list.
const MaximumDependencies = 200

// Reference names a declaration by identifier. DeclarationID, Class, Type and
// Origin are null when the identifier resolves to no declaration. A dangling
// identifier is shown only when it is identifier-shaped; anything else in a
// reference field could be a configured value, so it is omitted and counted.
type Reference struct {
	Identifier    string  `json:"identifier"`
	DeclarationID *string `json:"declarationId"`
	Class         *string `json:"class"`
	Type          *string `json:"type"`
	Origin        *string `json:"origin"`
}

// Dependencies describes one operator declaration, read from current
// revisions: the activations that list it, what it lists (an activation), the
// assets it references (a configuration), and the configurations that
// reference it (an asset). Asset reference keys come from the generated
// catalogue. Only identifiers leave this read.
type Dependencies struct {
	Status            string      `json:"status"`
	Declaration       Declaration `json:"declaration"`
	ActivatedBy       []Reference `json:"activatedBy"`
	Activates         []Reference `json:"activates"`
	Assets            []Reference `json:"assets"`
	ReferencedBy      []Reference `json:"referencedBy"`
	OmittedReferences int         `json:"omittedReferences"`
}

// danglingIdentifier is the shape a dangling reference must have to be
// echoed: reverse-DNS, at most 255 bytes, dot-separated labels of letters,
// digits, '_' and '-' with at least one dot, starting alphanumeric.
var danglingIdentifierShape = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]*(\.[A-Za-z0-9_-]+)+$`)

func danglingIdentifier(value string) bool {
	return len(value) <= 255 && danglingIdentifierShape.MatchString(value)
}

// ReadDependencies runs inside the caller's read-only transaction.
func ReadDependencies(ctx context.Context, tx pgx.Tx, declarationID string) (Dependencies, error) {
	id, err := parseDeclarationID(declarationID)
	if err != nil {
		return Dependencies{}, err
	}
	declaration, _, err := operatorDeclaration(ctx, tx, id)
	if err != nil {
		return Dependencies{}, err
	}
	result := Dependencies{Status: "complete", Declaration: declaration, ActivatedBy: []Reference{}, Activates: []Reference{}, Assets: []Reference{}, ReferencedBy: []Reference{}}
	partial := false

	var payload []byte
	if err := tx.QueryRow(ctx, `SELECT r.payload FROM mdm_declarations d JOIN mdm_declaration_revisions r ON r.id = d.current_revision_id AND r.declaration_id = d.id
    WHERE d.id = $1 AND octet_length(r.payload::text) <= $2`, id, maximumDiffPayloadBytes).Scan(&payload); err != nil {
		return Dependencies{}, ErrUnavailable
	}

	// Activations whose current revision lists this declaration. Activations
	// of any origin count: the server derives some, and they still deliver it.
	result.ActivatedBy, partial, err = references(ctx, tx, `SELECT d.identifier, d.id::text, d.declaration_class, d.declaration_type, d.origin
    FROM mdm_declarations d JOIN mdm_declaration_revisions r ON r.id = d.current_revision_id AND r.declaration_id = d.id
    WHERE d.declaration_class = 'activation' AND d.archived_at IS NULL AND jsonb_typeof(r.payload -> 'StandardConfigurations') = 'array'
      AND r.payload -> 'StandardConfigurations' ? $1
    ORDER BY d.identifier, d.id LIMIT $2`, declaration.Identifier, MaximumDependencies+1)
	if err != nil {
		return Dependencies{}, err
	}

	var listed []string
	switch declaration.Class {
	case "activation":
		listed = ActivationConfigurations(payload)
		result.Activates, result.OmittedReferences, err = resolve(ctx, tx, listed)
	case "configuration":
		listed, err = AssetReferences(declaration.Type, payload)
		if err != nil {
			return Dependencies{}, ErrUnavailable
		}
		result.Assets, result.OmittedReferences, err = resolve(ctx, tx, listed)
	case "asset":
		var more bool
		result.ReferencedBy, more, err = referencingConfigurations(ctx, tx, declaration.Identifier)
		partial = partial || more
	}
	if err != nil {
		return Dependencies{}, err
	}
	if len(listed) > MaximumDependencies {
		partial = true
	}
	if partial {
		result.Status = "partial"
	}
	return result, nil
}

func references(ctx context.Context, tx pgx.Tx, query string, args ...any) ([]Reference, bool, error) {
	rows, err := tx.Query(ctx, query, args...)
	if err != nil {
		return nil, false, ErrUnavailable
	}
	defer rows.Close()
	result := []Reference{}
	for rows.Next() {
		var reference Reference
		var id, class, kind, origin string
		if err := rows.Scan(&reference.Identifier, &id, &class, &kind, &origin); err != nil {
			return nil, false, ErrUnavailable
		}
		reference.DeclarationID, reference.Class, reference.Type, reference.Origin = &id, &class, &kind, &origin
		result = append(result, reference)
	}
	if rows.Err() != nil {
		return nil, false, ErrUnavailable
	}
	if len(result) > MaximumDependencies {
		return result[:MaximumDependencies], true, nil
	}
	return result, false, nil
}

// resolve keeps the listed order (already sorted), marks dangling
// identifiers with null declaration members, and omits (counting) dangling
// values that are not identifier-shaped.
func resolve(ctx context.Context, tx pgx.Tx, identifiers []string) ([]Reference, int, error) {
	if len(identifiers) > MaximumDependencies {
		identifiers = identifiers[:MaximumDependencies]
	}
	result := make([]Reference, 0, len(identifiers))
	if len(identifiers) == 0 {
		return result, 0, nil
	}
	rows, err := tx.Query(ctx, `SELECT identifier, id::text, declaration_class, declaration_type, origin FROM mdm_declarations WHERE archived_at IS NULL AND identifier = ANY($1::text[])`, identifiers)
	if err != nil {
		return nil, 0, ErrUnavailable
	}
	found := map[string]Reference{}
	for rows.Next() {
		var reference Reference
		var id, class, kind, origin string
		if err := rows.Scan(&reference.Identifier, &id, &class, &kind, &origin); err != nil {
			rows.Close()
			return nil, 0, ErrUnavailable
		}
		reference.DeclarationID, reference.Class, reference.Type, reference.Origin = &id, &class, &kind, &origin
		found[reference.Identifier] = reference
	}
	rows.Close()
	if rows.Err() != nil {
		return nil, 0, ErrUnavailable
	}
	omitted := 0
	for _, identifier := range identifiers {
		if reference, ok := found[identifier]; ok {
			result = append(result, reference)
			continue
		}
		if !danglingIdentifier(identifier) {
			omitted++
			continue
		}
		result = append(result, Reference{Identifier: identifier})
	}
	return result, omitted, nil
}

// referencingConfigurations narrows candidates in SQL to current configuration
// revisions holding the identifier as any string value, then keeps only those
// whose catalogue-derived asset reference keys actually name it.
func referencingConfigurations(ctx context.Context, tx pgx.Tx, identifier string) ([]Reference, bool, error) {
	const candidateLimit = 4 * MaximumDependencies
	rows, err := tx.Query(ctx, `SELECT d.identifier, d.id::text, d.declaration_class, d.declaration_type, d.origin, r.payload
    FROM mdm_declarations d JOIN mdm_declaration_revisions r ON r.id = d.current_revision_id AND r.declaration_id = d.id
    WHERE d.declaration_class = 'configuration' AND octet_length(r.payload::text) <= $3
      AND jsonb_path_exists(r.payload, 'lax $.** ? (@ == $identifier)', jsonb_build_object('identifier', $1::text))
    ORDER BY d.identifier, d.id LIMIT $2`, identifier, candidateLimit+1, maximumDiffPayloadBytes)
	if err != nil {
		return nil, false, ErrUnavailable
	}
	defer rows.Close()
	result := []Reference{}
	candidates := 0
	for rows.Next() {
		candidates++
		var reference Reference
		var id, class, kind, origin string
		var payload []byte
		if err := rows.Scan(&reference.Identifier, &id, &class, &kind, &origin, &payload); err != nil {
			return nil, false, ErrUnavailable
		}
		assets, err := AssetReferences(kind, payload)
		if err != nil {
			return nil, false, ErrUnavailable
		}
		for _, asset := range assets {
			if asset == identifier {
				reference.DeclarationID, reference.Class, reference.Type, reference.Origin = &id, &class, &kind, &origin
				result = append(result, reference)
				break
			}
		}
	}
	if rows.Err() != nil {
		return nil, false, ErrUnavailable
	}
	partial := candidates > candidateLimit
	if len(result) > MaximumDependencies {
		return result[:MaximumDependencies], true, nil
	}
	return result, partial, nil
}

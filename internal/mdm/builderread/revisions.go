package builderread

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/statusfacts"
)

// MaximumRevisions bounds a configuration's revision read.
const MaximumRevisions = 500

// maximumDiffPayloadBytes bounds what a diff reads from storage. Saved payloads
// are far smaller; JSONB text expansion stays well inside it.
const maximumDiffPayloadBytes = 4 << 20

var (
	ErrNotFound = errors.New("MDM builder configuration not found")
	ErrInvalid  = errors.New("MDM builder read is invalid")
)

// Declaration identifies the operator declaration a revision read is about.
type Declaration struct {
	ID         string `json:"id"`
	Identifier string `json:"identifier"`
	Class      string `json:"class"`
	Type       string `json:"type"`
}

// Revision is one immutable revision, named by its id. The server token is
// never returned (an unsalted payload digest is a value-guessing oracle);
// ReportedTargets uses it internally to count assigned enrolments whose
// latest declarations status report names this revision. Device-reported, so
// it is evidence, not authority. Ordinal 1 is the oldest revision. Author is
// the saving user's display name; it is null for a revision with no recorded
// author or an author who has no attributed display name (no login or email
// is substituted).
type Revision struct {
	Ordinal         int       `json:"ordinal"`
	ID              string    `json:"id"`
	CreatedAt       time.Time `json:"createdAt"`
	Current         bool      `json:"current"`
	ReportedTargets int64     `json:"reportedTargets"`
	Author          *string   `json:"author"`
}

type Revisions struct {
	Status      string      `json:"status"`
	Declaration Declaration `json:"declaration"`
	Revisions   []Revision  `json:"revisions"`
}

// RevisionRef names one side of a diff.
type RevisionRef struct {
	ID        string    `json:"id"`
	CreatedAt time.Time `json:"createdAt"`
}

// Diff is the key-path difference between two revisions of one declaration,
// keyed by revision id. Values and server tokens are never
// included.
type Diff struct {
	Declaration Declaration `json:"declaration"`
	From        RevisionRef `json:"from"`
	To          RevisionRef `json:"to"`
	Changes     []Change    `json:"changes"`
	Truncated   bool        `json:"truncated"`
}

func parseDeclarationID(value string) (uuid.UUID, error) {
	id, err := canonicalid.Read(value)
	if err != nil {
		return uuid.Nil, ErrInvalid
	}
	return id, nil
}

// operatorDeclaration loads an operator-authored declaration. Server-derived
// declarations (profile route, status subscription, agent package) are not
// library configurations and read as not found.
func operatorDeclaration(ctx context.Context, tx pgx.Tx, id uuid.UUID) (Declaration, string, error) {
	var declaration Declaration
	var reportKey string
	err := tx.QueryRow(ctx, `SELECT d.id::text, d.identifier, d.declaration_class, d.declaration_type, `+reportKeySQL+`
    FROM mdm_declarations d WHERE d.id = $1 AND `+operatorDeclarationPredicate()+` AND d.current_revision_id IS NOT NULL`, id).Scan(&declaration.ID, &declaration.Identifier, &declaration.Class, &declaration.Type, &reportKey)
	if errors.Is(err, pgx.ErrNoRows) {
		return Declaration{}, "", ErrNotFound
	}
	if err != nil {
		return Declaration{}, "", ErrUnavailable
	}
	return declaration, reportKey, nil
}

// ReadRevisions lists a declaration's revisions newest first, so a truncated
// list always keeps the current revision.
func ReadRevisions(ctx context.Context, tx pgx.Tx, declarationID string) (Revisions, error) {
	id, err := parseDeclarationID(declarationID)
	if err != nil {
		return Revisions{}, err
	}
	declaration, reportKey, err := operatorDeclaration(ctx, tx, id)
	if err != nil {
		return Revisions{}, err
	}
	result := Revisions{Status: "complete", Declaration: declaration, Revisions: []Revision{}}
	// Each assigned enrolment's report is expanded once (materialised) into its
	// reported token for this declaration (last entry wins, as on the device
	// tab), grouped by token, then joined to the revisions. Only facts from a
	// report of the device's current authentication generation count.
	rows, err := tx.Query(ctx, `WITH reported AS MATERIALIZED (
      SELECT DISTINCT ON (a.enrolment_id) a.enrolment_id, e.item->>'server-token' AS token
      FROM mdm_declaration_assignments a
      JOIN mdm_declaration_status_facts f ON f.enrolment_id = a.enrolment_id AND f.path = 'management.declarations'
        AND `+statusfacts.UsableStatusFactPredicate("f")+`
      CROSS JOIN LATERAL jsonb_array_elements(
        CASE WHEN jsonb_typeof(f.value -> $2::text) = 'array' THEN f.value -> $2::text ELSE '[]'::jsonb END
      ) WITH ORDINALITY AS e(item, ordinal)
      WHERE a.declaration_id = $1 AND e.item->>'identifier' = $3
      ORDER BY a.enrolment_id, e.ordinal DESC
    ), counts AS (SELECT token, count(*) AS reported FROM reported GROUP BY token)
    SELECT r.id::text, r.created_at, r.id = d.current_revision_id, count(*) OVER (), COALESCE(c.reported, 0), u.display_name
    FROM mdm_declarations d JOIN mdm_declaration_revisions r ON r.declaration_id = d.id
    LEFT JOIN counts c ON c.token = r.server_token
    LEFT JOIN users u ON u.id = r.author_user_id
    WHERE d.id = $1 ORDER BY r.created_at DESC, r.id DESC LIMIT $4`, id, reportKey, declaration.Identifier, MaximumRevisions+1)
	if err != nil {
		return Revisions{}, ErrUnavailable
	}
	defer rows.Close()
	for rows.Next() {
		var revision Revision
		var total int
		if err := rows.Scan(&revision.ID, &revision.CreatedAt, &revision.Current, &total, &revision.ReportedTargets, &revision.Author); err != nil {
			return Revisions{}, ErrUnavailable
		}
		revision.Ordinal = total - len(result.Revisions)
		revision.CreatedAt = revision.CreatedAt.UTC()
		result.Revisions = append(result.Revisions, revision)
	}
	if rows.Err() != nil {
		return Revisions{}, ErrUnavailable
	}
	if len(result.Revisions) > MaximumRevisions {
		result.Revisions = result.Revisions[:MaximumRevisions]
		result.Status = "partial"
	}
	return result, nil
}

// ReadDiff compares two revisions of one declaration named by revision id. A
// malformed id is ErrInvalid; an id that is not a revision of THIS
// declaration (another declaration's included) is ErrNotFound.
func ReadDiff(ctx context.Context, tx pgx.Tx, declarationID, fromRevisionID, toRevisionID string) (Diff, error) {
	declaration, from, fromPayload, to, toPayload, err := readRevisionPair(ctx, tx, declarationID, fromRevisionID, toRevisionID)
	if err != nil {
		return Diff{}, err
	}
	changes, truncated, err := DiffPayloads(fromPayload, toPayload)
	if err != nil {
		return Diff{}, ErrUnavailable
	}
	return Diff{Declaration: declaration, From: from, To: to, Changes: changes, Truncated: truncated}, nil
}

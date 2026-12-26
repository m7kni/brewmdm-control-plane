package declarative

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/pgconv"
	storepkg "github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
)

// Fixed reasons DisplayNameRefusal returns. They name a class, never a value, so
// a report built from them cannot carry the refused text.
const (
	DisplayNameEmpty            = "empty"
	DisplayNameTooLong          = "over the byte bound"
	DisplayNameInvalidUTF8      = "not valid UTF-8"
	DisplayNamePadded           = "leading or trailing whitespace"
	DisplayNameControl          = "control character"
	DisplayNameBidiControl      = "bidirectional embedding, override or isolate character"
	DisplayNameLineSeparator    = "line or paragraph separator"
	DisplayNameDirectionMark    = "direction mark"
	DisplayNameZeroWidth        = "zero-width character"
	DisplayNameByteOrderMark    = "byte order mark"
	displayNameBidiEmbedFirst   = 0x202a
	displayNameBidiEmbedLast    = 0x202e
	displayNameBidiIsolateFirst = 0x2066
	displayNameBidiIsolateLast  = 0x2069
)

// DisplayNameRefusal returns why name may not be stored as a declaration
// display name, or "" when it may. The rule is: valid UTF-8 of 1..limit bytes
// that is neither padded with nor made only of whitespace (refused, never
// trimmed), with no control characters (C0, DEL, C1 including U+0085), no
// bidirectional embedding, override or isolate characters (U+202A-202E,
// U+2066-2069), and none of the invisible format characters that make lookalike
// names: the line and paragraph separators (U+2028, U+2029), the direction marks
// LRM, RLM and ALM (U+200E, U+200F, U+061C), the zero-width characters U+200B,
// U+200C, U+200D and U+2060, and the byte order mark U+FEFF. The limit comes
// from api/admin-api-limits.v1.json. The database CHECKs enforce the subset that
// SQL can express; this function is the full rule.
func DisplayNameRefusal(name string, limit uint64) string {
	switch {
	case name == "":
		return DisplayNameEmpty
	case uint64(len(name)) > limit:
		return DisplayNameTooLong
	case !utf8.ValidString(name):
		return DisplayNameInvalidUTF8
	case strings.TrimSpace(name) != name:
		return DisplayNamePadded
	}
	for _, r := range name {
		switch {
		case unicode.IsControl(r):
			return DisplayNameControl
		case (r >= displayNameBidiEmbedFirst && r <= displayNameBidiEmbedLast) || (r >= displayNameBidiIsolateFirst && r <= displayNameBidiIsolateLast):
			return DisplayNameBidiControl
		case r == 0x2028 || r == 0x2029:
			return DisplayNameLineSeparator
		case r == 0x200e || r == 0x200f || r == 0x061c:
			return DisplayNameDirectionMark
		case r == 0x200b || r == 0x200c || r == 0x200d || r == 0x2060:
			return DisplayNameZeroWidth
		case r == 0xfeff:
			return DisplayNameByteOrderMark
		}
	}
	return ""
}

// ValidDeclarationDisplayName reports whether name may be stored as a
// declaration display name; see DisplayNameRefusal for the rule.
func ValidDeclarationDisplayName(name string, limit uint64) bool {
	return DisplayNameRefusal(name, limit) == ""
}

// ValidOperatorDisplayName applies ValidDeclarationDisplayName with the
// embedded admin API bound.
func ValidOperatorDisplayName(name string) bool {
	limits, err := adminapi.LimitsV1()
	return err == nil && ValidDeclarationDisplayName(name, limits.DeclarationDisplayNameUTF8Bytes)
}

// insertOperatorRevision appends an operator-saved revision and records the
// saving user. The tokens are derived by the revision trigger exactly as for
// CreateMDMDeclarationRevision; only the author column differs.
func insertOperatorRevision(ctx context.Context, tx pgx.Tx, revisionID, declarationID uuid.UUID, payload []byte, author uuid.UUID) error {
	_, err := tx.Exec(ctx, `INSERT INTO mdm_declaration_revisions (id, declaration_id, payload, payload_digest, server_token, author_user_id)
VALUES ($1, $2, $3::jsonb, decode(repeat('00', 32), 'hex'), '', $4)`, revisionID, declarationID, payload, author)
	return err
}

// setDeclarationDisplayName renames a declaration inside the save transaction.
func setDeclarationDisplayName(ctx context.Context, tx pgx.Tx, declarationID uuid.UUID, name string) error {
	if !ValidOperatorDisplayName(name) {
		return errors.New("declaration display name is invalid")
	}
	tag, err := tx.Exec(ctx, `UPDATE mdm_declarations SET display_name = $2 WHERE id = $1`, declarationID, name)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return ErrDeclarationNotFound
	}
	return nil
}

// Rename changes or clears the display name of one operator-authored
// declaration without saving a revision. An empty displayName clears the
// name; a non-empty one must satisfy ValidOperatorDisplayName. Revisions, their
// authors and every manifest token are untouched, and nothing is sent to a
// device: the name is console text only.
//
// The rename is an absolute replacement, so it takes no idempotency key and
// keeps no receipt. A rename that would not change the stored name writes
// nothing and no audit event; a real change writes one value-free
// mdm.declaration.renamed event in the same transaction. The caller must hold
// a credential-backed OperationsCreate session, re-proven under the
// declaration's manifest lock.
func (service *OperatorService) Rename(ctx context.Context, session auth.Session, declarationID, displayName string) (OperatorResult, error) {
	if service == nil || service.pool == nil || service.appender == nil {
		return OperatorResult{}, ErrOperatorUnavailable
	}
	actor, err := parseOperatorUUID(session.UserID)
	if err != nil {
		return OperatorResult{}, ErrOperatorForbidden
	}
	declaration, err := parseOperatorUUID(declarationID)
	if err != nil {
		return OperatorResult{}, ErrOperatorInvalidRequest
	}
	if displayName != "" && !ValidOperatorDisplayName(displayName) {
		return OperatorResult{}, ErrOperatorInvalidRequest
	}
	var result OperatorResult
	err = storepkg.WithTx(ctx, service.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		queries := mdmdb.New(service.pool).WithTx(tx)
		if err := queries.LockMDMDeclarationManifest(ctx, pgconv.ZeroToNullUUID(declaration)); err != nil {
			return classifyOperatorMutation(err)
		}
		if err := service.requireRename(ctx, tx, session); err != nil {
			return err
		}
		// Only declarations authored through the operator route carry a name.
		// The check names the one origin that may be renamed, so any other
		// origin, including one added later, is refused.
		origin, err := queries.GetMDMDeclarationOrigin(ctx, pgconv.ZeroToNullUUID(declaration))
		if err != nil {
			return classifyOperatorMutation(err)
		}
		if origin != "operator" {
			return ErrOperatorInvalidRequest
		}
		if err := refuseCohortUpdateSource(ctx, tx, declaration); err != nil {
			return err
		}
		var name *string
		if displayName != "" {
			name = &displayName
		}
		tag, err := tx.Exec(ctx, `UPDATE mdm_declarations SET display_name = $2 WHERE id = $1 AND display_name IS DISTINCT FROM $2::text`, declaration, name)
		if err != nil {
			return classifyOperatorMutation(err)
		}
		if tag.RowsAffected() == 1 {
			now, err := storepkg.DatabaseNow(ctx, tx)
			if err != nil {
				return ErrOperatorUnavailable
			}
			entry, err := audit.NewMDMDeclarationRenamed(actor, declaration, name == nil, now)
			if err != nil {
				return ErrOperatorInvalidRequest
			}
			if err := service.appender.Append(ctx, tx, entry); err != nil {
				return ErrOperatorUnavailable
			}
		}
		body, err := json.Marshal(struct {
			DeclarationID string  `json:"declarationId"`
			DisplayName   *string `json:"displayName"`
		}{declaration.String(), name})
		if err != nil {
			return ErrOperatorUnavailable
		}
		result = OperatorResult{Status: 200, Body: body}
		return nil
	})
	if err != nil {
		return OperatorResult{}, classifyOperatorMutation(err)
	}
	return result, nil
}

func (service *OperatorService) requireRename(ctx context.Context, tx pgx.Tx, session auth.Session) error {
	if session.AgentGrant != nil {
		return classifyOperatorAuthority(auth.RequireAgentGrant(ctx, tx, session, authz.OperationsCreate, true))
	}
	actor, sid, err := operatorSessionIDs(session)
	if err != nil {
		return err
	}
	return service.requireRoutine(ctx, tx, actor, sid, authz.OperationsCreate)
}

package accessread

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/store/authdb"
)

// UserQuery is the closed console grammar for the people list.
type UserQuery struct {
	Cursor        string
	Role          string
	State         string
	Search        string
	Sort          string
	Direction     string
	DirectoryOnly bool
}

type consoleUserCursor struct {
	QueryFingerprint string `json:"queryFingerprint"`
	ID               string `json:"id"`
	CreatedAt        string `json:"createdAt"`
	RowRole          string `json:"rowRole"`
	RowState         string `json:"rowState"`
}

// ListUsersForConsole returns a server-filtered, server-sorted page. The
// directory picker additionally searches active SCIM accounts by name or
// username; a scoped read token cannot use that projection.
func (service *Service) ListUsersForConsole(ctx context.Context, session auth.Session, query UserQuery) (UserPage, error) {
	if query.DirectoryOnly && (session.ReadGrant != nil) {
		return UserPage{}, ErrForbidden
	}
	normalized, cursor, err := normalizeUserQuery(query)
	if err != nil {
		return UserPage{}, ErrInvalidInput
	}
	result := UserPage{}
	err = service.withAuthorized(ctx, session, func(tx pgx.Tx, _ uuid.UUID) error {
		var afterID pgtype.UUID
		var afterCreatedAt pgtype.Timestamptz
		var afterRole, afterState string
		if cursor != nil {
			parsedID, idErr := canonicalUUID(cursor.ID)
			parsedTime, timeErr := canonicalTime(cursor.CreatedAt)
			if idErr != nil || timeErr != nil {
				return ErrInvalidInput
			}
			afterID, afterCreatedAt, afterRole, afterState = pgUUID(parsedID), pgTime(parsedTime), cursor.RowRole, cursor.RowState
		}
		var rows []accessUserLifecycleRow
		if normalized.DirectoryOnly {
			var err error
			rows, err = service.listDirectoryPeople(ctx, tx, normalized, afterID, afterCreatedAt)
			if err != nil {
				return err
			}
		} else {
			found, err := authdb.New(tx).ListAccessUsersForConsole(ctx, authdb.ListAccessUsersForConsoleParams{
				Role: nullableText(normalized.Role), State: nullableText(normalized.State), Search: nullableText(escapeLike(normalized.Search)),
				AfterID: afterID, SortKey: normalized.Sort, SortDirection: normalized.Direction, AfterCreatedAt: afterCreatedAt,
				AfterRole: afterRole, AfterState: afterState, PageSize: service.queryLimit(),
			})
			if err != nil {
				return err
			}
			rows = make([]accessUserLifecycleRow, 0, len(found))
			for _, row := range found {
				rows = append(rows, accessUserLifecycleRow{ID: row.ID, Role: row.Role, State: row.State, CreatedAt: row.CreatedAt, DisabledAt: row.DisabledAt})
			}
		}
		items := make([]User, 0, len(rows))
		for _, row := range rows {
			item, projectErr := userProjection(row)
			if projectErr != nil {
				return projectErr
			}
			if projectErr := service.enrichUser(ctx, tx, session, &item); projectErr != nil {
				return projectErr
			}
			items = append(items, item)
		}
		if uint64(len(items)) > service.pageItems {
			items = items[:service.pageItems]
			last := items[len(items)-1]
			next := encodeConsoleUserCursor(consoleUserCursor{
				QueryFingerprint: consoleUserQueryFingerprint(normalized),
				ID:               last.ID, CreatedAt: last.CreatedAt.UTC().Format(time.RFC3339Nano), RowRole: rowRole(last.Role), RowState: last.State,
			})
			result.NextCursor = &next
		}
		result.Items = items
		return nil
	})
	if err != nil {
		return UserPage{}, classify(err)
	}
	if result.Items == nil {
		result.Items = []User{}
	}
	result.RoleCapabilities = roleCapabilitySets()
	return result, nil
}

func normalizeUserQuery(query UserQuery) (UserQuery, *consoleUserCursor, error) {
	if !validRoleFilter(query.Role) || (query.State != "" && query.State != "active" && query.State != "disabled") || !validSearch(query.Search) || !validSort(query.Sort, query.Direction, "createdAt") {
		return UserQuery{}, nil, ErrInvalidInput
	}
	if query.Sort == "" {
		query.Sort, query.Direction = "createdAt", "desc"
	}
	query.Search = strings.ToLower(query.Search)
	if query.Cursor == "" {
		return query, nil, nil
	}
	cursor, err := parseConsoleUserCursor(query.Cursor)
	if err != nil || cursor.QueryFingerprint != consoleUserQueryFingerprint(query) {
		return UserQuery{}, nil, ErrInvalidInput
	}
	return query, &cursor, nil
}

func validRoleFilter(value string) bool { return value == "" || authz.ValidRole(authz.Role(value)) }
func validSearch(value string) bool {
	return value == "" || (!strings.ContainsRune(value, '\x00') && strings.TrimSpace(value) != "")
}

func validSort(sort, direction string, allowed ...string) bool {
	if (sort == "") != (direction == "") {
		return false
	}
	if sort == "" {
		return true
	}
	if direction != "asc" && direction != "desc" {
		return false
	}
	for _, candidate := range allowed {
		if sort == candidate {
			return true
		}
	}
	return false
}

func nullableText(value string) pgtype.Text { return pgtype.Text{String: value, Valid: value != ""} }

func escapeLike(value string) string {
	return strings.NewReplacer("\\", "\\\\", "%", "\\%", "_", "\\_").Replace(value)
}

func canonicalTime(value string) (time.Time, error) {
	parsed, err := time.Parse(time.RFC3339Nano, value)
	if err != nil || parsed.Location() != time.UTC || parsed.Format(time.RFC3339Nano) != value {
		return time.Time{}, ErrInvalidInput
	}
	return parsed, nil
}

func parseConsoleUserCursor(value string) (consoleUserCursor, error) {
	var cursor consoleUserCursor
	if !decodeConsoleCursor(value, &cursor) || !validConsoleQueryFingerprint(cursor.QueryFingerprint) || (cursor.RowRole != "" && !authz.ValidRole(authz.Role(cursor.RowRole)) && authz.Role(cursor.RowRole) != authz.Custom) || (cursor.RowState != "active" && cursor.RowState != "disabled") || encodeConsoleUserCursor(cursor) != value {
		return consoleUserCursor{}, ErrInvalidInput
	}
	if _, err := canonicalUUID(cursor.ID); err != nil {
		return consoleUserCursor{}, ErrInvalidInput
	}
	if _, err := canonicalTime(cursor.CreatedAt); err != nil {
		return consoleUserCursor{}, ErrInvalidInput
	}
	return cursor, nil
}

func decodeConsoleCursor(value string, target any) bool {
	raw, err := base64.RawURLEncoding.DecodeString(value)
	return err == nil && base64.RawURLEncoding.EncodeToString(raw) == value && json.Unmarshal(raw, target) == nil
}

func encodeConsoleUserCursor(cursor consoleUserCursor) string {
	raw, _ := json.Marshal(cursor)
	return base64.RawURLEncoding.EncodeToString(raw)
}

// rowRole is a user's role as a keyset cursor value: a user with no role sorts
// as the empty string, matching COALESCE(role, ”) in the list query.
func rowRole(role *authz.Role) string {
	if role == nil {
		return ""
	}
	return string(*role)
}

func consoleUserQueryFingerprint(query UserQuery) string {
	return consoleQueryFingerprint(struct {
		List          string `json:"list"`
		Role          string `json:"role"`
		State         string `json:"state"`
		Search        string `json:"search"`
		Sort          string `json:"sort"`
		Direction     string `json:"direction"`
		DirectoryOnly bool   `json:"directoryOnly,omitempty"`
	}{List: "users", Role: query.Role, State: query.State, Search: query.Search, Sort: query.Sort, Direction: query.Direction, DirectoryOnly: query.DirectoryOnly})
}

func consoleQueryFingerprint(query any) string {
	raw, _ := json.Marshal(query)
	sum := sha256.Sum256(raw)
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func validConsoleQueryFingerprint(value string) bool {
	raw, err := base64.RawURLEncoding.DecodeString(value)
	return err == nil && len(raw) == sha256.Size && base64.RawURLEncoding.EncodeToString(raw) == value
}

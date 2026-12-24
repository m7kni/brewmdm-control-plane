package policyread

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/store/policydb"
)

// RevisionQuery is the closed console list grammar. Its cursor is bound to
// the normalized filters and ordering so it cannot cross query results.
type RevisionQuery struct {
	Cursor            string
	FormulaeAdmission string
	CasksAdmission    string
	Search            string
	Sort              string
	Direction         string
}

type consoleRevisionCursor struct {
	QueryFingerprint string `json:"queryFingerprint"`
	Revision         uint64 `json:"revision"`
	ActivatedAt      string `json:"activatedAt"`
}

// ListRevisionsForConsole returns a server-sorted, filter-bound revision page.
func (service *Service) ListRevisionsForConsole(ctx context.Context, session auth.Session, query RevisionQuery) (RevisionPage, error) {
	normalized, cursor, err := normalizeRevisionQuery(query)
	if err != nil {
		return RevisionPage{}, ErrInvalidInput
	}
	result := RevisionPage{}
	err = service.withAuthorized(ctx, session, func(queries *policydb.Queries) error {
		var afterRevision pgtype.Int8
		var afterActivatedAt pgtype.Timestamptz
		if cursor != nil {
			afterRevision = pgtype.Int8{Int64: int64(cursor.Revision), Valid: true} // #nosec G115 -- normalizeRevisionQuery validates the int64 boundary.
			parsed, parseErr := time.Parse(time.RFC3339Nano, cursor.ActivatedAt)
			if parseErr != nil || parsed.Location() != time.UTC || parsed.Format(time.RFC3339Nano) != cursor.ActivatedAt {
				return ErrInvalidInput
			}
			afterActivatedAt = pgtype.Timestamptz{Time: parsed, Valid: true}
		}
		baselines, queryErr := queries.ListPolicyReadBaselinesForConsole(ctx, policydb.ListPolicyReadBaselinesForConsoleParams{
			FormulaeAdmission: nullableText(normalized.FormulaeAdmission),
			CasksAdmission:    nullableText(normalized.CasksAdmission),
			Search:            nullableText(escapePolicyLike(normalized.Search)),
			AfterRevision:     afterRevision,
			SortKey:           normalized.Sort,
			SortDirection:     normalized.Direction,
			AfterActivatedAt:  afterActivatedAt,
			PageLimit:         service.queryLimit(),
		})
		if queryErr != nil {
			return queryErr
		}
		items := make([]PolicyRevision, 0, len(baselines))
		for _, baseline := range baselines {
			item, projectErr := service.projectRevision(ctx, queries, baseline)
			if projectErr != nil {
				return projectErr
			}
			items = append(items, item)
		}
		result, queryErr = pageConsoleRevisions(items, normalized, service.pageItems, service.responseBytes)
		if queryErr != nil {
			return queryErr
		}
		return nil
	})
	if err != nil {
		return RevisionPage{}, classify(err)
	}
	if result.Items == nil {
		result.Items = []PolicyRevision{}
	}
	return result, nil
}

func pageConsoleRevisions(items []PolicyRevision, query RevisionQuery, pageItems, responseBytes uint64) (RevisionPage, error) {
	if pageItems == 0 || responseBytes == 0 || pageItems >= uint64(math.MaxInt32) || responseBytes >= uint64(math.MaxInt64) {
		return RevisionPage{}, ErrUnavailable
	}
	count := len(items)
	if uint64(count) > pageItems {
		count = int(pageItems)
	}
	for {
		page := RevisionPage{Items: append([]PolicyRevision{}, items[:count]...)}
		if count < len(items) {
			if count == 0 || page.Items[count-1].ActivatedAt == nil {
				return RevisionPage{}, ErrUnavailable
			}
			last := page.Items[count-1]
			next := encodeConsoleRevisionCursor(consoleRevisionCursor{
				QueryFingerprint: consoleRevisionQueryFingerprint(query), Revision: last.Revision,
				ActivatedAt: last.ActivatedAt.UTC().Format(time.RFC3339Nano),
			})
			page.NextCursor = &next
		}
		encoded, err := json.Marshal(page)
		if err != nil {
			return RevisionPage{}, ErrUnavailable
		}
		if uint64(len(encoded)+1) <= responseBytes {
			return page, nil
		}
		if count == 0 {
			return RevisionPage{}, ErrUnavailable
		}
		count--
	}
}

// GetRevision is the bounded deep-link projection for one immutable revision.
func (service *Service) GetRevision(ctx context.Context, session auth.Session, revision uint64) (PolicyRevision, error) {
	if revision == 0 || revision > uint64(math.MaxInt64) {
		return PolicyRevision{}, ErrInvalidInput
	}
	var result PolicyRevision
	err := service.withAuthorized(ctx, session, func(queries *policydb.Queries) error {
		baseline, queryErr := queries.GetPolicyReadBaselineByRevision(ctx, int64(revision)) // #nosec G115 -- explicit MaxInt64 guard above.
		if errors.Is(queryErr, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if queryErr != nil {
			return queryErr
		}
		item, projectErr := service.projectRevision(ctx, queries, baseline)
		if projectErr != nil {
			return projectErr
		}
		result = item
		return nil
	})
	if err != nil {
		return PolicyRevision{}, classify(err)
	}
	return result, nil
}

func (service *Service) projectRevision(ctx context.Context, queries *policydb.Queries, baseline policydb.PolicyBaseline) (PolicyRevision, error) {
	policy, err := projectPolicy(baseline)
	if err != nil {
		return PolicyRevision{}, err
	}
	previous := defaultPolicy()
	if policy.Revision > 1 {
		before, queryErr := queries.GetPolicyReadBaselineImmediatelyBeforeRevision(ctx, baseline.Revision)
		if errors.Is(queryErr, pgx.ErrNoRows) {
			return PolicyRevision{}, ErrUnavailable
		}
		if queryErr != nil {
			return PolicyRevision{}, queryErr
		}
		previous, err = projectPolicy(before)
		if err != nil {
			return PolicyRevision{}, err
		}
	}
	return PolicyRevision{Policy: policy, ComparedToRevision: previous.Revision, Changes: policyChanges(previous, policy)}, nil
}

func normalizeRevisionQuery(query RevisionQuery) (RevisionQuery, *consoleRevisionCursor, error) {
	if !validAdmission(query.FormulaeAdmission) || !validAdmission(query.CasksAdmission) {
		return RevisionQuery{}, nil, ErrInvalidInput
	}
	if query.Search != "" && (strings.ContainsRune(query.Search, '\x00') || strings.TrimSpace(query.Search) == "") {
		return RevisionQuery{}, nil, ErrInvalidInput
	}
	query.Search = strings.ToLower(query.Search)
	if (query.Sort == "") != (query.Direction == "") {
		return RevisionQuery{}, nil, ErrInvalidInput
	}
	if query.Sort == "" {
		query.Sort, query.Direction = "revision", "desc"
	}
	if (query.Sort != "revision" && query.Sort != "activatedAt") || (query.Direction != "asc" && query.Direction != "desc") {
		return RevisionQuery{}, nil, ErrInvalidInput
	}
	if query.Cursor == "" {
		return query, nil, nil
	}
	cursor, err := parseConsoleRevisionCursor(query.Cursor)
	if err != nil || cursor.QueryFingerprint != consoleRevisionQueryFingerprint(query) {
		return RevisionQuery{}, nil, ErrInvalidInput
	}
	return query, &cursor, nil
}

func validAdmission(value string) bool { return value == "" || value == "open" || value == "allowlist" }

func escapePolicyLike(value string) string {
	return strings.NewReplacer("\\", "\\\\", "%", "\\%", "_", "\\_").Replace(value)
}

func nullableText(value string) pgtype.Text { return pgtype.Text{String: value, Valid: value != ""} }

func parseConsoleRevisionCursor(value string) (consoleRevisionCursor, error) {
	raw, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil || base64.RawURLEncoding.EncodeToString(raw) != value {
		return consoleRevisionCursor{}, ErrInvalidInput
	}
	var cursor consoleRevisionCursor
	if json.Unmarshal(raw, &cursor) != nil || cursor.Revision == 0 || cursor.Revision > uint64(math.MaxInt64) || !validConsoleQueryFingerprint(cursor.QueryFingerprint) || cursor.ActivatedAt == "" || encodeConsoleRevisionCursor(cursor) != value {
		return consoleRevisionCursor{}, ErrInvalidInput
	}
	parsed, parseErr := time.Parse(time.RFC3339Nano, cursor.ActivatedAt)
	if parseErr != nil || parsed.Location() != time.UTC || parsed.Format(time.RFC3339Nano) != cursor.ActivatedAt {
		return consoleRevisionCursor{}, ErrInvalidInput
	}
	return cursor, nil
}

func encodeConsoleRevisionCursor(cursor consoleRevisionCursor) string {
	raw, _ := json.Marshal(cursor)
	return base64.RawURLEncoding.EncodeToString(raw)
}

func consoleRevisionQueryFingerprint(query RevisionQuery) string {
	raw, _ := json.Marshal(struct {
		FormulaeAdmission string `json:"formulaeAdmission"`
		CasksAdmission    string `json:"casksAdmission"`
		Search            string `json:"search"`
		Sort              string `json:"sort"`
		Direction         string `json:"direction"`
	}{FormulaeAdmission: query.FormulaeAdmission, CasksAdmission: query.CasksAdmission, Search: query.Search, Sort: query.Sort, Direction: query.Direction})
	sum := sha256.Sum256(raw)
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func validConsoleQueryFingerprint(value string) bool {
	raw, err := base64.RawURLEncoding.DecodeString(value)
	return err == nil && len(raw) == sha256.Size && base64.RawURLEncoding.EncodeToString(raw) == value
}

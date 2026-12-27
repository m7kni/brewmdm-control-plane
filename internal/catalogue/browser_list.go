package catalogue

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
)

type BrowserSortDirection string

const (
	BrowserSortAscending  BrowserSortDirection = "asc"
	BrowserSortDescending BrowserSortDirection = "desc"
)

type BrowserCatalogueSort string

const (
	BrowserCatalogueSortDisplayName      BrowserCatalogueSort = "displayName"
	BrowserCatalogueSortIdentity         BrowserCatalogueSort = "identity"
	BrowserCatalogueSortKind             BrowserCatalogueSort = "kind"
	BrowserCatalogueSortAvailableVersion BrowserCatalogueSort = "availableVersion"
)

type BrowserRequestSort string

const (
	BrowserRequestSortCreatedAt BrowserRequestSort = "createdAt"
	BrowserRequestSortIdentity  BrowserRequestSort = "identity"
)

type BrowserCatalogueListQuery struct {
	Search          string
	Kind            string
	Required        *bool
	SelfInstallable *bool
	Sort            BrowserCatalogueSort
	Direction       BrowserSortDirection
	Cursor          string
}

type BrowserRequestListQuery struct {
	Search      string
	State       RequestState
	Kind        string
	CreatorKind string
	Sort        BrowserRequestSort
	Direction   BrowserSortDirection
	Cursor      string
}

type BrowserCataloguePage struct {
	Items      []Entry `json:"items"`
	NextCursor *string `json:"nextCursor"`
}

type BrowserRequestPage struct {
	Items      []Request `json:"items"`
	NextCursor *string   `json:"nextCursor"`
}

func NormalizeBrowserCatalogueListQuery(query BrowserCatalogueListQuery) (BrowserCatalogueListQuery, error) {
	if query.Kind != "" && query.Kind != "formula" && query.Kind != "cask" ||
		query.Sort != "" && query.Sort != BrowserCatalogueSortDisplayName && query.Sort != BrowserCatalogueSortIdentity && query.Sort != BrowserCatalogueSortKind && query.Sort != BrowserCatalogueSortAvailableVersion ||
		query.Direction != "" && query.Direction != BrowserSortAscending && query.Direction != BrowserSortDescending {
		return BrowserCatalogueListQuery{}, ErrInvalidRequest
	}
	if query.Sort == "" {
		query.Sort = BrowserCatalogueSortDisplayName
	}
	if query.Direction == "" {
		query.Direction = BrowserSortAscending
	}
	return query, nil
}

// RequestApprovedAwaitingActivation is a list filter, not a stored lifecycle state.
const RequestApprovedAwaitingActivation RequestState = "approved-awaiting-activation"

func NormalizeBrowserRequestListQuery(query BrowserRequestListQuery) (BrowserRequestListQuery, error) {
	if query.State != "" && query.State != RequestPending && query.State != RequestApproved && query.State != RequestApprovedAwaitingActivation && query.State != RequestRejected && query.State != RequestWithdrawn ||
		strings.ContainsRune(query.Search, '\x00') ||
		query.Kind != "" && query.Kind != "formula" && query.Kind != "cask" ||
		query.CreatorKind != "" && query.CreatorKind != "console-user" && query.CreatorKind != "device-self-service" ||
		query.Sort != "" && query.Sort != BrowserRequestSortCreatedAt && query.Sort != BrowserRequestSortIdentity ||
		query.Direction != "" && query.Direction != BrowserSortAscending && query.Direction != BrowserSortDescending {
		return BrowserRequestListQuery{}, ErrInvalidRequest
	}
	if query.Sort == "" {
		query.Sort = BrowserRequestSortCreatedAt
	}
	if query.Direction == "" {
		if query.Sort == BrowserRequestSortCreatedAt {
			query.Direction = BrowserSortDescending
		} else {
			query.Direction = BrowserSortAscending
		}
	}
	return query, nil
}

type browserRequestCursor struct {
	QueryFingerprint string `json:"queryFingerprint"`
	CreatedAt        string `json:"createdAt,omitempty"`
	Value            string `json:"value,omitempty"`
	ID               string `json:"id"`
}

func parseBrowserRequestCursor(query BrowserRequestListQuery) (browserRequestCursor, error) {
	if query.Cursor == "" {
		return browserRequestCursor{}, nil
	}
	raw, err := base64.RawURLEncoding.DecodeString(query.Cursor)
	if err != nil || base64.RawURLEncoding.EncodeToString(raw) != query.Cursor {
		return browserRequestCursor{}, ErrInvalidRequest
	}
	var cursor browserRequestCursor
	if json.Unmarshal(raw, &cursor) != nil || !validBrowserRequestCursor(cursor) || !validBrowserRequestCursorValue(query, cursor) ||
		cursor.QueryFingerprint != browserRequestQueryFingerprint(query) ||
		encodeBrowserRequestCursor(cursor) != query.Cursor {
		return browserRequestCursor{}, ErrInvalidRequest
	}
	return cursor, nil
}

func nextBrowserRequestCursor(query BrowserRequestListQuery, request Request) (string, error) {
	cursor := browserRequestCursor{QueryFingerprint: browserRequestQueryFingerprint(query), ID: request.ID}
	switch query.Sort {
	case BrowserRequestSortCreatedAt:
		cursor.CreatedAt = request.CreatedAt.UTC().Format(time.RFC3339Nano)
	case BrowserRequestSortIdentity:
		cursor.Value = request.Identity
	default:
		return "", ErrInvalidRequest
	}
	if !validBrowserRequestCursor(cursor) || !validBrowserRequestCursorValue(query, cursor) {
		return "", ErrUnavailable
	}
	return encodeBrowserRequestCursor(cursor), nil
}

func encodeBrowserRequestCursor(cursor browserRequestCursor) string {
	raw, err := json.Marshal(cursor)
	if err != nil {
		return ""
	}
	return base64.RawURLEncoding.EncodeToString(raw)
}

func validBrowserRequestCursor(cursor browserRequestCursor) bool {
	if !validBrowserRequestQueryFingerprint(cursor.QueryFingerprint) || !canonicalid.Valid(cursor.ID) {
		return false
	}
	return cursor.CreatedAt != "" || cursor.Value != ""
}

func browserRequestQueryFingerprint(query BrowserRequestListQuery) string {
	hash := sha256.New()
	for _, field := range []string{
		"brewmdm/catalogue-browser-request-list-query/v1",
		query.Search,
		string(query.State),
		query.Kind,
		query.CreatorKind,
		string(query.Sort),
		string(query.Direction),
	} {
		var length [8]byte
		binary.BigEndian.PutUint64(length[:], uint64(len(field)))
		_, _ = hash.Write(length[:])
		_, _ = hash.Write([]byte(field))
	}
	return base64.RawURLEncoding.EncodeToString(hash.Sum(nil))
}

func validBrowserRequestQueryFingerprint(value string) bool {
	decoded, err := base64.RawURLEncoding.DecodeString(value)
	return err == nil && len(decoded) == sha256.Size && base64.RawURLEncoding.EncodeToString(decoded) == value
}

func validBrowserRequestCursorValue(query BrowserRequestListQuery, cursor browserRequestCursor) bool {
	switch query.Sort {
	case BrowserRequestSortCreatedAt:
		parsed, err := time.Parse(time.RFC3339Nano, cursor.CreatedAt)
		return err == nil && parsed.Location() == time.UTC && parsed.Format(time.RFC3339Nano) == cursor.CreatedAt && cursor.Value == ""
	case BrowserRequestSortIdentity:
		return cursor.Value != "" && cursor.CreatedAt == ""
	default:
		return false
	}
}

func browserCursorID(cursor browserRequestCursor) uuid.UUID {
	parsed, _ := canonicalid.Read(cursor.ID)
	return parsed
}

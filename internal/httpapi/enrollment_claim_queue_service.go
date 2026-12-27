package httpapi

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-protocol/go/deviceauthv2"

	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

var (
	ErrEnrollmentClaimQueueForbidden   = errors.New("enrollment claim queue is forbidden")
	ErrEnrollmentClaimQueueInvalid     = errors.New("enrollment claim queue input is invalid")
	ErrEnrollmentClaimQueueUnavailable = errors.New("enrollment claim queue is unavailable")
)

type EnrollmentClaimQueueItem struct {
	ClaimID            string     `json:"claimId"`
	KeyFingerprint     string     `json:"keyFingerprint"`
	ProposedDeviceName string     `json:"proposedDeviceName"`
	ProposedPlacement  *string    `json:"proposedPlacement"`
	State              string     `json:"state"`
	RefusalReason      *string    `json:"refusalReason"`
	RefusedAt          *time.Time `json:"refusedAt"`
	CreatedAt          time.Time  `json:"createdAt"`
	ExpiresAt          time.Time  `json:"expiresAt"`
}

type EnrollmentClaimQueuePage struct {
	ReaderChoices       []endpoint.ReaderChoice       `json:"readerChoices,omitempty"`
	ReaderConfirmations []endpoint.ReaderConfirmation `json:"readerConfirmations,omitempty"`
	// NextChoiceCursor continues readerChoices on their own pages.
	NextChoiceCursor *string `json:"nextChoiceCursor,omitempty"`
	// NextConfirmationCursor continues readerConfirmations on their own pages.
	NextConfirmationCursor *string                    `json:"nextConfirmationCursor,omitempty"`
	Items                  []EnrollmentClaimQueueItem `json:"items"`
	NextCursor             *string                    `json:"nextCursor"`
}

type EnrollmentClaimQueueQuery struct {
	Search    string
	Sort      string
	Direction string
	Cursor    string
	Filters   map[string]string
	// ConfirmationCursor reads the next page of confirmed matches alone. It
	// stays out of the pending-claim cursor binding.
	ConfirmationCursor string `json:"-"`
	// ChoiceCursor reads the next page of suggested Macs alone.
	ChoiceCursor string `json:"-"`
}

type EnrollmentClaimQueueReads interface {
	ListEnrollmentClaims(context.Context, auth.Session, string) (EnrollmentClaimQueuePage, error)
	ListEnrollmentClaimsQuery(context.Context, auth.Session, EnrollmentClaimQueueQuery) (EnrollmentClaimQueuePage, error)
}

type EnrollmentClaimQueueService struct {
	pool      *pgxpool.Pool
	pageItems uint64
}

func NewEnrollmentClaimQueueService(pool *pgxpool.Pool, pageItems uint64) *EnrollmentClaimQueueService {
	return &EnrollmentClaimQueueService{pool: pool, pageItems: pageItems}
}

func (service *EnrollmentClaimQueueService) ListEnrollmentClaims(ctx context.Context, session auth.Session, cursor string) (EnrollmentClaimQueuePage, error) {
	parsed, err := parseEnrollmentClaimQueueCursor(cursor)
	if err != nil {
		return EnrollmentClaimQueuePage{}, ErrEnrollmentClaimQueueInvalid
	}
	if service == nil || service.pool == nil || service.pageItems == 0 || service.pageItems >= uint64(math.MaxInt64) || ctx == nil {
		return EnrollmentClaimQueuePage{}, ErrEnrollmentClaimQueueForbidden
	}
	var result EnrollmentClaimQueuePage
	pageLimit := int64(service.pageItems + 1) // #nosec G115 -- service.pageItems is nonzero and strictly below MaxInt64 above.
	err = store.WithTx(ctx, service.pool, pgx.TxOptions{AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return fmt.Errorf("enrollment queue clock: %w", err)
		}
		err = auth.RequireActorCapabilityRead(ctx, tx, session, now, authz.DeviceApprove)
		if errors.Is(err, auth.ErrSessionUnavailable) {
			return ErrEnrollmentClaimQueueForbidden
		}
		if err != nil {
			return fmt.Errorf("authorize enrollment queue: %w", err)
		}
		rows, err := tx.Query(ctx, `
			SELECT id, key_fingerprint, proposed_name, proposed_placement,
			       completion_refusal_reason, completion_refused_at, created_at, expires_at
			FROM device_enrollment_claims
			WHERE ((status = 'proof_verified' AND completion_refusal_reason IS NULL)
			       OR (status = 'approved' AND completion_refusal_reason = 'active-name-conflict' AND completion_refused_at IS NOT NULL))
			  AND expires_at > clock_timestamp()
			  AND ($1::timestamptz IS NULL OR (created_at, id) < ($1, $2::uuid))
			ORDER BY created_at DESC, id DESC LIMIT $3`, parsed.createdAt, parsed.id, pageLimit)
		if err != nil {
			return fmt.Errorf("list enrollment claims: %w", err)
		}
		defer rows.Close()
		for rows.Next() {
			var item EnrollmentClaimQueueItem
			var fingerprint []byte
			if err := rows.Scan(&item.ClaimID, &fingerprint, &item.ProposedDeviceName, &item.ProposedPlacement, &item.RefusalReason, &item.RefusedAt, &item.CreatedAt, &item.ExpiresAt); err != nil {
				return err
			}
			setEnrollmentClaimQueueState(&item)
			if !validEnrollmentClaimQueueItem(item, fingerprint) {
				return ErrEnrollmentClaimQueueUnavailable
			}
			item.KeyFingerprint = base64.RawURLEncoding.EncodeToString(fingerprint)
			item.CreatedAt, item.ExpiresAt = item.CreatedAt.UTC(), item.ExpiresAt.UTC()
			result.Items = append(result.Items, item)
		}
		if err := rows.Err(); err != nil {
			return fmt.Errorf("iterate enrollment claims: %w", err)
		}
		if uint64(len(result.Items)) > service.pageItems {
			result.Items = result.Items[:service.pageItems]
			last := result.Items[len(result.Items)-1]
			value := encodeEnrollmentClaimQueueCursor(enrollmentClaimQueueCursor{CreatedAt: last.CreatedAt.Format(time.RFC3339Nano), ID: last.ClaimID})
			result.NextCursor = &value
		}
		return nil
	})
	if err != nil {
		return EnrollmentClaimQueuePage{}, classifyEnrollmentClaimQueueError(err)
	}
	if result.Items == nil {
		result.Items = []EnrollmentClaimQueueItem{}
	}
	return result, nil
}

func (service *EnrollmentClaimQueueService) ListEnrollmentClaimsQuery(ctx context.Context, session auth.Session, query EnrollmentClaimQueueQuery) (EnrollmentClaimQueuePage, error) {
	query, err := normalizeEnrollmentClaimQueueQuery(query)
	if err != nil {
		return EnrollmentClaimQueuePage{}, ErrEnrollmentClaimQueueInvalid
	}
	cursor, err := parseEnrollmentClaimQueueBoundCursor(query.Cursor, query)
	if err != nil {
		return EnrollmentClaimQueuePage{}, ErrEnrollmentClaimQueueInvalid
	}
	confirmationAfter, err := parseEnrollmentClaimQueueCursor(query.ConfirmationCursor)
	if err != nil || query.ConfirmationCursor != "" && (query.Cursor != "" || query.Search != "" || len(query.Filters) != 0) {
		return EnrollmentClaimQueuePage{}, ErrEnrollmentClaimQueueInvalid
	}
	choiceAfter, err := parseReaderChoiceCursor(query.ChoiceCursor)
	if err != nil || query.ChoiceCursor != "" && (query.ConfirmationCursor != "" || query.Cursor != "" || query.Search != "" || len(query.Filters) != 0) {
		return EnrollmentClaimQueuePage{}, ErrEnrollmentClaimQueueInvalid
	}
	if service == nil || service.pool == nil || service.pageItems == 0 || service.pageItems >= uint64(math.MaxInt64) || ctx == nil {
		return EnrollmentClaimQueuePage{}, ErrEnrollmentClaimQueueForbidden
	}
	order, err := enrollmentClaimQueueOrder(query.Sort, query.Direction)
	if err != nil {
		return EnrollmentClaimQueuePage{}, ErrEnrollmentClaimQueueInvalid
	}
	var result EnrollmentClaimQueuePage
	pageLimit := int64(service.pageItems + 1) // #nosec G115 -- bounded above by MaxInt64.
	txCtx := obs.WithTransactionOperation(ctx, obs.TransactionEnrollmentClaimList)
	err = store.WithTx(txCtx, service.pool, pgx.TxOptions{AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return fmt.Errorf("enrollment queue clock: %w", err)
		}
		err = auth.RequireActorCapabilityRead(ctx, tx, session, now, authz.DeviceApprove)
		if errors.Is(err, auth.ErrSessionUnavailable) {
			return ErrEnrollmentClaimQueueForbidden
		}
		if err != nil {
			return fmt.Errorf("authorize enrollment queue: %w", err)
		}
		if query.ConfirmationCursor != "" {
			return service.readConfirmations(ctx, tx, session, confirmationAfter, &result)
		}
		if query.ChoiceCursor != "" {
			return service.readChoices(ctx, tx, session, choiceAfter, &result)
		}
		searchPredicate, searchArg := enrollmentClaimQueueSearch(query.Search)
		keyset, keyArgs := enrollmentClaimQueueKeyset(query, cursor)
		statePredicate := enrollmentClaimQueueStatePredicate(query.Filters["state"])
		args := append([]any{searchArg, query.Filters["placement"]}, keyArgs...)
		rows, err := tx.Query(ctx, `
			SELECT id, key_fingerprint, proposed_name, proposed_placement,
			       completion_refusal_reason, completion_refused_at, created_at, expires_at
			FROM device_enrollment_claims
			WHERE `+statePredicate+` AND expires_at > clock_timestamp()
			  AND `+searchPredicate+`
			  AND ($2::text = '' OR proposed_placement = $2)
			  `+keyset+`
			ORDER BY `+order+`
			LIMIT $5`, append(args, pageLimit)...)
		if err != nil {
			return fmt.Errorf("list queried enrollment claims: %w", err)
		}
		defer rows.Close()
		for rows.Next() {
			var item EnrollmentClaimQueueItem
			var fingerprint []byte
			if err := rows.Scan(&item.ClaimID, &fingerprint, &item.ProposedDeviceName, &item.ProposedPlacement, &item.RefusalReason, &item.RefusedAt, &item.CreatedAt, &item.ExpiresAt); err != nil {
				return err
			}
			setEnrollmentClaimQueueState(&item)
			if !validEnrollmentClaimQueueItem(item, fingerprint) {
				return ErrEnrollmentClaimQueueUnavailable
			}
			item.KeyFingerprint = base64.RawURLEncoding.EncodeToString(fingerprint)
			item.CreatedAt, item.ExpiresAt = item.CreatedAt.UTC(), item.ExpiresAt.UTC()
			result.Items = append(result.Items, item)
		}
		if err := rows.Err(); err != nil {
			return fmt.Errorf("iterate queried enrollment claims: %w", err)
		}
		if uint64(len(result.Items)) > service.pageItems {
			result.Items = result.Items[:service.pageItems]
			next := encodeEnrollmentClaimQueueBoundCursor(enrollmentClaimQueueBoundCursorFromItem(query.Sort, result.Items[len(result.Items)-1]), query)
			result.NextCursor = &next
		}
		// The first page of suggestions and of confirmed matches ride only on
		// the first pending-claim page.
		if session.ReadGrant != nil || query.Cursor != "" {
			return nil
		}
		if err := service.readChoices(ctx, tx, session, nil, &result); err != nil {
			return err
		}
		return service.readConfirmations(ctx, tx, session, enrollmentClaimQueueCursor{}, &result)
	})
	if err != nil {
		return EnrollmentClaimQueuePage{}, classifyEnrollmentClaimQueueError(err)
	}
	if result.Items == nil {
		result.Items = []EnrollmentClaimQueueItem{}
	}
	return result, nil
}

// readChoices reads one page of suggested Macs after the cursor.
func (service *EnrollmentClaimQueueService) readChoices(ctx context.Context, tx pgx.Tx, session auth.Session, after *endpoint.ReaderChoiceCursor, result *EnrollmentClaimQueuePage) error {
	if session.ReadGrant != nil {
		return nil
	}
	choices, next, err := endpoint.ReadReaderChoices(ctx, tx, session.UserID, after, int64(service.pageItems)) // #nosec G115 -- callers bound pageItems strictly below MaxInt64.
	if err != nil {
		return err
	}
	result.ReaderChoices = choices
	if next != nil {
		raw, _ := json.Marshal(next)
		value := base64.RawURLEncoding.EncodeToString(raw)
		result.NextChoiceCursor = &value
	}
	return nil
}

// parseReaderChoiceCursor accepts only the canonical encoding this service
// issued; an empty value is the first page.
func parseReaderChoiceCursor(value string) (*endpoint.ReaderChoiceCursor, error) {
	if value == "" {
		return nil, nil
	}
	raw, err := base64.RawURLEncoding.DecodeString(value)
	var cursor endpoint.ReaderChoiceCursor
	if err != nil || json.Unmarshal(raw, &cursor) != nil || len(cursor.Selection) != 64 || strings.Trim(cursor.Selection, "0123456789abcdef") != "" ||
		!utf8.ValidString(cursor.Name) || !utf8.ValidString(cursor.Serial) || !utf8.ValidString(cursor.Profile) {
		return nil, ErrEnrollmentClaimQueueInvalid
	}
	canonical, _ := json.Marshal(cursor)
	if base64.RawURLEncoding.EncodeToString(canonical) != value {
		return nil, ErrEnrollmentClaimQueueInvalid
	}
	return &cursor, nil
}

// readConfirmations reads one page of confirmed matches after the cursor,
// whose createdAt and id carry the decision time and receipt.
func (service *EnrollmentClaimQueueService) readConfirmations(ctx context.Context, tx pgx.Tx, session auth.Session, after enrollmentClaimQueueCursor, result *EnrollmentClaimQueuePage) error {
	if session.ReadGrant != nil {
		return nil
	}
	var position *endpoint.ReaderConfirmationCursor
	if after.id != nil && after.createdAt != nil {
		position = &endpoint.ReaderConfirmationCursor{DecidedAt: *after.createdAt, Receipt: *after.id}
	}
	confirmed, next, err := endpoint.ReadReaderConfirmations(ctx, tx, session.UserID, position, int64(service.pageItems)) // #nosec G115 -- callers bound pageItems strictly below MaxInt64.
	if err != nil {
		return err
	}
	result.ReaderConfirmations = confirmed
	if next != nil {
		value := encodeEnrollmentClaimQueueCursor(enrollmentClaimQueueCursor{CreatedAt: next.DecidedAt.UTC().Format(time.RFC3339Nano), ID: next.Receipt.String()})
		result.NextConfirmationCursor = &value
	}
	return nil
}

type enrollmentClaimQueueCursor struct {
	CreatedAt string `json:"createdAt"`
	ID        string `json:"id"`
	createdAt *time.Time
	id        *uuid.UUID
}

func parseEnrollmentClaimQueueCursor(value string) (enrollmentClaimQueueCursor, error) {
	if value == "" {
		return enrollmentClaimQueueCursor{}, nil
	}
	raw, err := base64.RawURLEncoding.DecodeString(value)
	var cursor enrollmentClaimQueueCursor
	if err != nil || base64.RawURLEncoding.EncodeToString(raw) != value || json.Unmarshal(raw, &cursor) != nil {
		return enrollmentClaimQueueCursor{}, ErrEnrollmentClaimQueueInvalid
	}
	id, idErr := canonicalid.Read(cursor.ID)
	at, timeErr := time.Parse(time.RFC3339Nano, cursor.CreatedAt)
	if idErr != nil || timeErr != nil || at.Location() != time.UTC || at.Format(time.RFC3339Nano) != cursor.CreatedAt || encodeEnrollmentClaimQueueCursor(cursor) != value {
		return enrollmentClaimQueueCursor{}, ErrEnrollmentClaimQueueInvalid
	}
	cursor.id, cursor.createdAt = &id, &at
	return cursor, nil
}

func encodeEnrollmentClaimQueueCursor(cursor enrollmentClaimQueueCursor) string {
	raw, _ := json.Marshal(struct {
		CreatedAt string `json:"createdAt"`
		ID        string `json:"id"`
	}{cursor.CreatedAt, cursor.ID})
	return base64.RawURLEncoding.EncodeToString(raw)
}

func normalizeEnrollmentClaimQueueQuery(input EnrollmentClaimQueueQuery) (EnrollmentClaimQueueQuery, error) {
	if !validEnrollmentClaimQueueFreeText(input.Search) {
		return EnrollmentClaimQueueQuery{}, ErrEnrollmentClaimQueueInvalid
	}
	if input.Filters == nil {
		input.Filters = map[string]string{}
	}
	for key, value := range input.Filters {
		if value == "" {
			return EnrollmentClaimQueueQuery{}, ErrEnrollmentClaimQueueInvalid
		}
		switch key {
		case "state":
			if value != "proof-verified" && value != "blocked" {
				return EnrollmentClaimQueueQuery{}, ErrEnrollmentClaimQueueInvalid
			}
		case "placement":
			if !validEnrollmentClaimQueueFreeText(value) {
				return EnrollmentClaimQueueQuery{}, ErrEnrollmentClaimQueueInvalid
			}
		default:
			return EnrollmentClaimQueueQuery{}, ErrEnrollmentClaimQueueInvalid
		}
	}
	if input.Sort == "" && input.Direction == "" {
		input.Sort, input.Direction = "createdAt", "desc"
	} else if input.Sort == "" || (input.Direction != "asc" && input.Direction != "desc") {
		return EnrollmentClaimQueueQuery{}, ErrEnrollmentClaimQueueInvalid
	}
	switch input.Sort {
	case "proposedDeviceName", "createdAt", "expiresAt":
	default:
		return EnrollmentClaimQueueQuery{}, ErrEnrollmentClaimQueueInvalid
	}
	return input, nil
}

func validEnrollmentClaimQueueFreeText(value string) bool {
	return utf8.ValidString(value) && !strings.ContainsRune(value, '\x00')
}

func enrollmentClaimQueueOrder(sort, direction string) (string, error) {
	if direction != "asc" && direction != "desc" {
		return "", ErrEnrollmentClaimQueueInvalid
	}
	suffix := " ASC, id ASC"
	if direction == "desc" {
		suffix = " DESC, id DESC"
	}
	switch sort {
	case "proposedDeviceName":
		return "proposed_name" + suffix, nil
	case "createdAt":
		return "created_at" + suffix, nil
	case "expiresAt":
		return "expires_at" + suffix, nil
	default:
		return "", ErrEnrollmentClaimQueueInvalid
	}
}

type enrollmentClaimQueueBoundCursor struct {
	Key   string                    `json:"key"`
	ID    string                    `json:"id"`
	Query EnrollmentClaimQueueQuery `json:"query"`
}

func parseEnrollmentClaimQueueBoundCursor(value string, query EnrollmentClaimQueueQuery) (enrollmentClaimQueueBoundCursor, error) {
	if value == "" {
		return enrollmentClaimQueueBoundCursor{}, nil
	}
	raw, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil || base64.RawURLEncoding.EncodeToString(raw) != value {
		return enrollmentClaimQueueBoundCursor{}, ErrEnrollmentClaimQueueInvalid
	}
	var cursor enrollmentClaimQueueBoundCursor
	if json.Unmarshal(raw, &cursor) != nil || !canonicalid.Valid(cursor.ID) {
		return enrollmentClaimQueueBoundCursor{}, ErrEnrollmentClaimQueueInvalid
	}
	cursor.Query.Cursor = ""
	normalized, err := normalizeEnrollmentClaimQueueQuery(cursor.Query)
	if err != nil || !sameEnrollmentClaimQueueQuery(normalized, query) || !validEnrollmentClaimQueueCursorKey(normalized.Sort, cursor.Key) || encodeEnrollmentClaimQueueBoundCursor(cursor, normalized) != value {
		return enrollmentClaimQueueBoundCursor{}, ErrEnrollmentClaimQueueInvalid
	}
	return cursor, nil
}

func encodeEnrollmentClaimQueueBoundCursor(cursor enrollmentClaimQueueBoundCursor, query EnrollmentClaimQueueQuery) string {
	query.Cursor = ""
	cursor.Query = query
	raw, _ := json.Marshal(cursor)
	return base64.RawURLEncoding.EncodeToString(raw)
}

func validEnrollmentClaimQueueCursorKey(sort, value string) bool {
	if sort == "createdAt" || sort == "expiresAt" {
		at, err := time.Parse(time.RFC3339Nano, value)
		return err == nil && at.Location() == time.UTC && at.Format(time.RFC3339Nano) == value
	}
	return value != ""
}

func enrollmentClaimQueueBoundCursorFromItem(sort string, item EnrollmentClaimQueueItem) enrollmentClaimQueueBoundCursor {
	key := item.CreatedAt.Format(time.RFC3339Nano)
	switch sort {
	case "proposedDeviceName":
		key = item.ProposedDeviceName
	case "expiresAt":
		key = item.ExpiresAt.Format(time.RFC3339Nano)
	}
	return enrollmentClaimQueueBoundCursor{Key: key, ID: item.ClaimID}
}

func enrollmentClaimQueueKeyset(query EnrollmentClaimQueueQuery, cursor enrollmentClaimQueueBoundCursor) (string, []any) {
	if cursor.ID == "" {
		return "AND $3::text IS NULL AND $4::uuid IS NULL", []any{nil, nil}
	}
	operator := ">"
	if query.Direction == "desc" {
		operator = "<"
	}
	column := "created_at"
	cast := "timestamptz"
	switch query.Sort {
	case "proposedDeviceName":
		column, cast = "proposed_name", "text"
	case "expiresAt":
		column = "expires_at"
	}
	return "AND (" + column + ", id) " + operator + " ($3::" + cast + ", $4::uuid)", []any{cursor.Key, cursor.ID}
}

func sameEnrollmentClaimQueueQuery(left, right EnrollmentClaimQueueQuery) bool {
	if left.Search != right.Search || left.Sort != right.Sort || left.Direction != right.Direction || len(left.Filters) != len(right.Filters) {
		return false
	}
	for key, value := range left.Filters {
		if right.Filters[key] != value {
			return false
		}
	}
	return true
}

// A locator search is exact. Only non-locator input searches free-text fields.
// Both predicates use $1, and the input is bound rather than added to SQL.
func enrollmentClaimQueueSearch(search string) (predicate string, arg any) {
	code := strings.ToUpper(strings.TrimSpace(search))
	if validOwnerEnrollmentLocator(code) {
		digest := sha256.Sum256([]byte(code))
		return "locator_digest = $1::bytea", digest[:]
	}
	return `($1::text = '' OR id::text ILIKE '%' || $1 || '%' ESCAPE E'\\'
	       OR replace(replace(trim(trailing '=' from encode(key_fingerprint, 'base64')), '+', '-'), '/', '_') ILIKE '%' || $1 || '%' ESCAPE E'\\'
	       OR proposed_name ILIKE '%' || $1 || '%' ESCAPE E'\\'
	       OR COALESCE(proposed_placement, '') ILIKE '%' || $1 || '%' ESCAPE E'\\')`, escapeEnrollmentClaimQueueILIKE(search)
}

func escapeEnrollmentClaimQueueILIKE(value string) string {
	return strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(value)
}

func enrollmentClaimQueueStatePredicate(state string) string {
	proofVerified := "status = 'proof_verified' AND completion_refusal_reason IS NULL"
	blocked := "status = 'approved' AND completion_refusal_reason = 'active-name-conflict' AND completion_refused_at IS NOT NULL"
	switch state {
	case "proof-verified":
		return "(" + proofVerified + ")"
	case "blocked":
		return "(" + blocked + ")"
	default:
		return "((" + proofVerified + ") OR (" + blocked + "))"
	}
}

func setEnrollmentClaimQueueState(item *EnrollmentClaimQueueItem) {
	if item.RefusalReason != nil {
		item.State = "blocked"
		if item.RefusedAt != nil {
			utc := item.RefusedAt.UTC()
			item.RefusedAt = &utc
		}
		return
	}
	item.State = "proof-verified"
}

func validEnrollmentClaimQueueItem(item EnrollmentClaimQueueItem, fingerprint []byte) bool {
	validState := item.State == "proof-verified" && item.RefusalReason == nil && item.RefusedAt == nil ||
		item.State == "blocked" && item.RefusalReason != nil && *item.RefusalReason == "active-name-conflict" && item.RefusedAt != nil && !item.RefusedAt.IsZero()
	return canonicalid.Valid(item.ClaimID) && len(fingerprint) == int(deviceauthv2.DeviceAuthenticationV2DigestBytes) &&
		validOwnerEnrollmentText(item.ProposedDeviceName, deviceauthv2.DeviceAuthenticationV2DeviceNameUTF8Bytes, true) &&
		(item.ProposedPlacement == nil || validOwnerEnrollmentText(*item.ProposedPlacement, deviceauthv2.DeviceAuthenticationV2PlacementUTF8Bytes, false)) &&
		validState && !item.CreatedAt.IsZero() && !item.ExpiresAt.IsZero() && item.ExpiresAt.After(item.CreatedAt)
}

func classifyEnrollmentClaimQueueError(err error) error {
	if errors.Is(err, ErrEnrollmentClaimQueueForbidden) || errors.Is(err, ErrEnrollmentClaimQueueInvalid) || errors.Is(err, ErrEnrollmentClaimQueueUnavailable) {
		return err
	}
	return ErrEnrollmentClaimQueueUnavailable
}

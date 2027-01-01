// Package auditexport materializes bounded, redacted raw audit evidence.
package auditexport

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
)

const (
	MaximumRows        = 10_000
	ArtifactRetention  = 24 * time.Hour
	TimelinePageSize   = 50
	TimelineWindowSize = 10_000
)

// TimelineEvent excludes raw audit payloads and artifact content. It can
// carry typed summaries or a masked before/after pair.
type TimelineEvent struct {
	ID            string    `json:"id"`
	EventType     string    `json:"eventType"`
	ActorUserID   *string   `json:"actorUserId"`
	ActorDeviceID *string   `json:"actorDeviceId"`
	SubjectID     *string   `json:"subjectId"`
	OccurredAt    time.Time `json:"occurredAt"`
	Names
	Changes             *Changes                          `json:"changes,omitempty"`
	ExportSummary       *ExportSummary                    `json:"exportSummary,omitempty"`
	LocalCommandOutcome *audit.PackageLocalCommandOutcome `json:"localCommandOutcome,omitempty"`
}

// ExportSummary describes an export without disclosing its rows.
type ExportSummary struct {
	Kind     string `json:"kind"`
	Scope    string `json:"scope"`
	RowCount int64  `json:"rowCount"`
}

type TimelineQuery struct {
	Category    string
	ActorUserID string
	DeviceID    string
	From        *time.Time
	Until       *time.Time
	Search      string
	EventNames  []string
	Cursor      string
	EventID     string
}

type TimelinePage struct {
	Items           []TimelineEvent `json:"items"`
	HasMore         bool            `json:"hasMore"`
	WindowTruncated bool            `json:"windowTruncated"`
	WindowToken     string          `json:"windowToken"`
	NextCursor      string          `json:"nextCursor"`
}

type windowBoundary struct {
	At time.Time `json:"at"`
	ID string    `json:"id"`
}

type windowClaims struct {
	Upper        windowBoundary  `json:"upper"`
	Lower        windowBoundary  `json:"lower"`
	Before       *windowBoundary `json:"before,omitempty"`
	FilterDigest string          `json:"filterDigest"`
	Truncated    bool            `json:"truncated"`
}

// windowFilterDigest binds all re-supplied filters without putting variable-sized
// event names or JSON-escaped search text into the cursor. JSON framing prevents
// ambiguous concatenation; sorting and trimming match the query/export contract.
// Base64 preserves search bytes even for invalid UTF-8 admitted by Valid (JSON
// strings alone would replace them and could alias distinct searches).
func windowFilterDigest(query TimelineQuery) string {
	boundary := func(value *time.Time) string {
		if value == nil {
			return ""
		}
		return value.UTC().Format(time.RFC3339Nano)
	}
	payload, _ := json.Marshal(struct {
		Category, Actor, Device, From, Until, Search string
		EventNames                                   []string
	}{query.Category, query.ActorUserID, query.DeviceID, boundary(query.From), boundary(query.Until),
		base64.RawStdEncoding.EncodeToString([]byte(strings.TrimSpace(query.Search))), canonicalNames(query.EventNames)})
	digest := sha256.Sum256(payload)
	return hex.EncodeToString(digest[:])
}

// A cursor has at most three boundaries (35-byte RFC3339Nano time including
// offset, 36-byte UUID, 17 bytes of boundary JSON framing each), a 64-byte hex
// digest, and less than 100 bytes of top-level framing including truncated=false.
// Thus payload <= 428 bytes, base64url <= 571, separator + SHA-256 MAC = 44:
// total <= 615, independent of category, actor, search escaping and name count.
func (service *Service) signWindow(claims windowClaims) string {
	payload, _ := json.Marshal(claims)
	mac := hmac.New(sha256.New, service.cursorKey[:])
	_, _ = mac.Write(payload)
	return base64.RawURLEncoding.EncodeToString(payload) + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func (service *Service) parseWindow(token string, query TimelineQuery) (windowClaims, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 2 || len(token) > 4096 {
		return windowClaims{}, ErrInvalidRequest
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return windowClaims{}, ErrInvalidRequest
	}
	signature, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return windowClaims{}, ErrInvalidRequest
	}
	mac := hmac.New(sha256.New, service.cursorKey[:])
	_, _ = mac.Write(payload)
	if !hmac.Equal(mac.Sum(nil), signature) {
		return windowClaims{}, ErrInvalidRequest
	}
	var claims windowClaims
	if json.Unmarshal(payload, &claims) != nil || !canonicalid.Valid(claims.Upper.ID) || !canonicalid.Valid(claims.Lower.ID) || claims.Upper.At.Before(claims.Lower.At) ||
		claims.FilterDigest != windowFilterDigest(query) {
		return windowClaims{}, ErrInvalidRequest
	}
	return claims, nil
}

func (query TimelineQuery) Valid() bool {
	if !validAuditRange(query.From, query.Until) || (query.DeviceID != "" && !canonicalid.Valid(query.DeviceID)) {
		return false
	}
	if query.EventID != "" {
		return canonicalid.Valid(query.EventID) && query.Category == "" && query.ActorUserID == "" && query.DeviceID == "" && query.Search == "" && len(query.EventNames) == 0 && query.Cursor == ""
	}
	if len(query.Search) > 100 || len(query.Category) > 64 || len(query.Cursor) > 4096 {
		return false
	}
	if !validAuditActor(query.ActorUserID) || !validEventNames(query.EventNames) {
		return false
	}
	for _, c := range query.Category {
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
			return false
		}
	}
	return true
}

func validEventNames(names []string) bool {
	admitted := audit.KnownFoundationEventNames()
	// An event-name filter holds each admitted name at most once, so the whole
	// vocabulary is always selectable however it grows.
	if len(names) > len(admitted) {
		return false
	}
	known := make(map[string]bool)
	for _, name := range admitted {
		known[name] = true
	}
	seen := make(map[string]bool)
	for _, name := range names {
		if !known[name] || seen[name] {
			return false
		}
		seen[name] = true
	}
	return true
}

func canonicalNames(names []string) []string {
	result := append([]string{}, names...)
	sort.Strings(result)
	return result
}

func matchingEventTypes(category, search string, selected ...string) []string {
	needle := normalizeEventSearch(search)
	matches := make([]string, 0)
	for _, eventType := range audit.KnownFoundationEventNames() {
		if !eventInCategory(eventType, category) {
			continue
		}
		if len(selected) > 0 && !containsName(selected, eventType) {
			continue
		}
		normalized := normalizeEventSearch(eventType)
		if needle == "" || strings.Contains(normalized, needle) || strings.Contains(strings.ToLower(eventType), strings.ToLower(search)) {
			matches = append(matches, eventType)
		}
	}
	return matches
}

func eventInCategory(eventType, category string) bool {
	switch category {
	case "":
		return true
	case "sensitive":
		// Sensitive access spans domains. This filter covers existing audit_events,
		// not receipts held in separate ledgers outside the signed viewer window.
		switch eventType {
		case string(audit.SensitiveValueRead), string(audit.SensitiveRevealBurst), string(audit.MDMLocationRead), string(audit.ExportDownloaded), string(audit.MDMProfileDownloaded),
			string(audit.MDMActivationLockBypassRevealed), string(audit.MDMLocalAdminPasswordRevealed),
			string(audit.MDMRecoveryLockPasswordRevealed), string(audit.MDMDeclarationRevisionValuesRead), string(audit.MDMProfileRevisionValuesRead), string(audit.MDMEffectiveValuesRead),
			"mdm.filevault.prk-revealed", "mdm.filevault.reveal-burst":
			return true
		default:
			return false
		}
	default:
		return strings.SplitN(eventType, ".", 2)[0] == category
	}
}

func normalizeEventSearch(value string) string {
	words := strings.Fields(strings.NewReplacer(".", " ", "-", " ", "_", " ").Replace(strings.ToLower(value)))
	for i, word := range words {
		// Event names mix spellings and the console shows British ones.
		switch word {
		case "enrolment":
			words[i] = "enrollment"
		case "preauthorisation":
			words[i] = "preauthorization"
		case "materialised":
			words[i] = "materialized"
		}
	}
	return strings.Join(words, " ")
}

func containsName(names []string, name string) bool {
	for _, item := range names {
		if item == name {
			return true
		}
	}
	return false
}

func (service *Service) Timeline(ctx context.Context, query TimelineQuery) (TimelinePage, error) {
	if service == nil || service.pool == nil || ctx == nil || !query.Valid() {
		return TimelinePage{}, ErrInvalidRequest
	}
	// The closed event vocabulary turns text search into exact event-type matches.
	// A read-only transaction and statement timeout bound each request on the shared pool;
	// admission queues inside the same two-second budget.
	caller := ctx
	ctx, cancel := context.WithTimeout(ctx, timelineReadBudget)
	defer cancel()
	fail := func(stage obs.ReadStage, cause error) (TimelinePage, error) {
		return TimelinePage{}, service.unavailable(caller, ctx, obs.ReadSurfaceAuditTimeline, stage, cause)
	}
	release, err := service.admitTimeline(ctx)
	if err != nil {
		return fail(obs.ReadStageAdmission, err)
	}
	defer release()
	tx, err := service.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return fail(obs.ReadStageBegin, err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	if _, err = tx.Exec(ctx, `SET LOCAL statement_timeout = '1500ms'`); err != nil {
		return fail(obs.ReadStageConfigure, err)
	}
	actor, agent := auth.AdmittedAgent(ctx)
	if agent {
		if err := auth.RequireAgentGrant(ctx, tx, actor, authz.AuditRead, false); err != nil {
			return TimelinePage{}, err
		}
	}
	page := TimelinePage{Items: make([]TimelineEvent, 0, TimelinePageSize)}
	names := canonicalNames(query.EventNames)
	var claims windowClaims
	if query.Cursor != "" {
		claims, err = service.parseWindow(query.Cursor, query)
		if err != nil {
			return TimelinePage{}, ErrInvalidRequest
		}
	} else {
		var at time.Time
		var id string
		err = tx.QueryRow(ctx, `SELECT occurred_at, id::text FROM audit_events
			WHERE occurred_at >= COALESCE($1::timestamptz, '-infinity')
			AND occurred_at < COALESCE($2::timestamptz, 'infinity')
			ORDER BY occurred_at DESC, id DESC LIMIT 1`, rangeBound(query.From), rangeBound(query.Until)).Scan(&at, &id)
		if errors.Is(err, pgx.ErrNoRows) {
			return page, nil
		}
		if err != nil {
			return fail(obs.ReadStageAnchor, err)
		}
		claims = windowClaims{Upper: windowBoundary{at, id}, FilterDigest: windowFilterDigest(query)}
	}
	// The index-backed overflow probe visits at most 10,001 rows.
	var overflowID string
	var overflowErr error
	if query.Cursor == "" {
		overflowErr = tx.QueryRow(ctx, `SELECT id::text FROM audit_events
        WHERE (occurred_at, id) <= ($1, $2::uuid) AND occurred_at >= COALESCE($4::timestamptz, '-infinity')
        ORDER BY occurred_at DESC, id DESC OFFSET $3 LIMIT 1`,
			claims.Upper.At, claims.Upper.ID, TimelineWindowSize, rangeBound(query.From)).Scan(&overflowID)
	}
	if overflowErr != nil && !errors.Is(overflowErr, pgx.ErrNoRows) {
		return fail(obs.ReadStageWindow, overflowErr)
	}
	if query.Cursor == "" {
		claims.Truncated = overflowErr == nil
		err = tx.QueryRow(ctx, `SELECT occurred_at, id::text FROM audit_events WHERE (occurred_at,id) <= ($1,$2::uuid) AND occurred_at >= COALESCE($4::timestamptz, '-infinity') ORDER BY occurred_at DESC,id DESC OFFSET $3 LIMIT 1`, claims.Upper.At, claims.Upper.ID, TimelineWindowSize-1, rangeBound(query.From)).Scan(&claims.Lower.At, &claims.Lower.ID)
		if errors.Is(err, pgx.ErrNoRows) {
			err = tx.QueryRow(ctx, `SELECT occurred_at,id::text FROM audit_events WHERE (occurred_at,id) <= ($1,$2::uuid) AND occurred_at >= COALESCE($3::timestamptz, '-infinity') ORDER BY occurred_at,id LIMIT 1`, claims.Upper.At, claims.Upper.ID, rangeBound(query.From)).Scan(&claims.Lower.At, &claims.Lower.ID)
		}
		if err != nil {
			return fail(obs.ReadStageWindow, err)
		}
	}
	page.WindowTruncated = claims.Truncated
	if query.EventID == "" {
		window := claims
		window.Before = nil
		page.WindowToken = service.signWindow(window)
	}
	eventTypes := matchingEventTypes(query.Category, query.Search, names...)
	if len(eventTypes) == 0 {
		return page, nil
	}
	// MATERIALIZED guarantees that selective predicates inspect only the newest
	// 10,000 raw rows, even when PostgreSQL estimates a rare filter poorly.
	rows, err := tx.Query(ctx, `WITH recent AS MATERIALIZED (
        SELECT id, event_type, actor_user_id, actor_device_id, subject_id, occurred_at
        FROM audit_events WHERE (occurred_at, id) <= ($1, $2::uuid)
        AND (occurred_at, id) >= ($9, $10::uuid)
        ORDER BY occurred_at DESC, id DESC LIMIT $3
    ), selected AS MATERIALIZED (
        SELECT id, event_type, actor_user_id, actor_device_id, subject_id, occurred_at
        FROM recent WHERE ($4::timestamptz IS NULL OR (occurred_at, id) < ($4, NULLIF($5, '')::uuid))
        AND event_type = ANY($6::text[])
        AND `+eventActorFilterSQL+`
        AND ($11::text = '' OR id = NULLIF($11, '')::uuid)
        AND ($12::text = '' OR actor_device_id = NULLIF($12, '')::uuid OR subject_id = NULLIF($12, '')::uuid)
        ORDER BY occurred_at DESC, id DESC LIMIT $8
    ) SELECT selected.id::text, selected.event_type, selected.actor_user_id::text,
        selected.actor_device_id::text, selected.subject_id::text, selected.occurred_at, summary.row_count,
        `+eventNameFieldsSQL+`, `+timelineActorAttributionFieldsSQL+`, `+eventChangesSQL+`,
        CASE WHEN `+localCommandEventSQL+` THEN payload.data->>'commandKind' END,
        CASE WHEN `+localCommandEventSQL+` THEN payload.data->>'disposition' END
        FROM selected LEFT JOIN LATERAL (
            SELECT data FROM audit_events WHERE id = selected.id
            AND (`+localCommandEventSQL+` OR selected.event_type IN ('settings.runtime.changed', 'package.taxonomy.override.changed',
                'mdm.update-latest.hold-acknowledged', 'mdm.package-catalogue.revision-promoted', 'brewfile.source-revised'))
            LIMIT 1
        ) payload ON true
        `+eventNameJoinsSQL+timelineActorAttributionJoinsSQL+` LEFT JOIN compliance_export_audit_summaries summary
            ON summary.event_id = selected.id AND selected.event_type IN ('export.materialized', 'export.downloaded')
        ORDER BY selected.occurred_at DESC, selected.id DESC`, claims.Upper.At, claims.Upper.ID,
		TimelineWindowSize, boundaryAt(claims.Before), boundaryID(claims.Before), eventTypes, query.ActorUserID, TimelinePageSize+1, claims.Lower.At, claims.Lower.ID, query.EventID, query.DeviceID)
	if err != nil {
		return fail(obs.ReadStagePage, err)
	}
	for rows.Next() {
		var event TimelineEvent
		var rowCount *int64
		var changes json.RawMessage
		var commandKind, disposition *string
		if err = rows.Scan(&event.ID, &event.EventType, &event.ActorUserID, &event.ActorDeviceID, &event.SubjectID, &event.OccurredAt, &rowCount,
			&event.ActorUserName, &event.ActorDeviceName, &event.SubjectName, &event.SubjectKind, &event.ActorTokenID, &event.ActorTokenName, &changes,
			&commandKind, &disposition); err != nil {
			rows.Close()
			return fail(obs.ReadStagePage, err)
		}
		event.Changes = maskedChanges(changes)
		if commandKind != nil && disposition != nil {
			event.LocalCommandOutcome = &audit.PackageLocalCommandOutcome{CommandKind: *commandKind, Disposition: *disposition}
		}
		if rowCount != nil {
			event.ExportSummary = &ExportSummary{Kind: "compliance-posture-devices", Scope: "devices", RowCount: *rowCount}
		}
		page.Items = append(page.Items, event)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return fail(obs.ReadStagePage, err)
	}
	if len(page.Items) > TimelinePageSize {
		page.HasMore = true
		page.Items = page.Items[:TimelinePageSize]
	}
	// Sign-in names are optional browser presentation. The event store,
	// exports and delegated API responses retain their original projection.
	if !agent && service.ssoProfiles != nil {
		service.labelTimelineActors(ctx, tx, page.Items)
		if err := ctx.Err(); err != nil {
			return fail(obs.ReadStagePage, err)
		}
	}
	if len(page.Items) > 0 {
		last := page.Items[len(page.Items)-1]
		claims.Before = &windowBoundary{last.OccurredAt, last.ID}
		if page.HasMore {
			page.NextCursor = service.signWindow(claims)
		}
	}
	return page, nil
}

func boundaryAt(boundary *windowBoundary) *time.Time {
	if boundary == nil {
		return nil
	}
	return &boundary.At
}
func boundaryID(boundary *windowBoundary) string {
	if boundary == nil {
		return ""
	}
	return boundary.ID
}

type Format string

const (
	JSON Format = "json"
	CSV  Format = "csv"
)

type Scope struct {
	EventTypes      []string        `json:"eventTypes,omitempty"`
	From            *time.Time      `json:"from,omitempty"`
	Until           *time.Time      `json:"until,omitempty"`
	Category        string          `json:"category,omitempty"`
	ActorID         string          `json:"actorId,omitempty"`
	DeviceID        string          `json:"deviceId,omitempty"`
	Search          string          `json:"search,omitempty"`
	WindowToken     string          `json:"windowToken,omitempty"`
	WindowUpper     *windowBoundary `json:"windowUpper,omitempty"`
	WindowLower     *windowBoundary `json:"windowLower,omitempty"`
	WindowTruncated bool            `json:"windowTruncated,omitempty"`
}

type Event struct {
	ID            string          `json:"id"`
	EventType     string          `json:"eventType"`
	ActorUserID   *string         `json:"actorUserId"`
	ActorDeviceID *string         `json:"actorDeviceId"`
	SubjectID     *string         `json:"subjectId"`
	OccurredAt    time.Time       `json:"occurredAt"`
	Data          json.RawMessage `json:"data"`
	Names
}

type Artifact struct {
	ID             string    `json:"id"`
	Format         Format    `json:"format"`
	Content        []byte    `json:"-"`
	ContentType    string    `json:"contentType"`
	RowCount       int       `json:"rowCount"`
	MaximumRows    int       `json:"maximumRows"`
	Truncated      bool      `json:"truncated"`
	EvidenceDigest string    `json:"evidenceDigest"`
	CreatedAt      time.Time `json:"createdAt"`
	ExpiresAt      time.Time `json:"expiresAt"`
}

type HistoryState string

const (
	Available HistoryState = "available"
	Expired   HistoryState = "expired"
)

type HistoryItem struct {
	ID              string       `json:"id"`
	RequesterUserID string       `json:"requestedByUserId"`
	Format          Format       `json:"format"`
	Scope           Scope        `json:"scope"`
	RowCount        int          `json:"rowCount"`
	MaximumRows     int          `json:"maximumRows"`
	Truncated       bool         `json:"truncated"`
	State           HistoryState `json:"state"`
	CreatedAt       time.Time    `json:"createdAt"`
	ExpiresAt       time.Time    `json:"expiresAt"`
}

var (
	ErrInvalidRequest = errors.New("invalid audit export request")
	ErrUnavailable    = errors.New("audit export unavailable")
	ErrNotFound       = errors.New("audit export is not available")
)

type Service struct {
	pool          *pgxpool.Pool
	ssoProfiles   *brewcrypto.TxCipherFactory
	timelineSlots chan struct{}
	// timelineAdmissionWait bounds how long a read queues for a slot. It is
	// spent inside the read's own budget, never added to it.
	timelineAdmissionWait time.Duration
	// bound derives the end-to-end context of one windowed export (Timeline reads keep
	// timelineReadBudget). NewService sets readBudgetContext; a nil bound means the same.
	bound     func(context.Context) (context.Context, context.CancelFunc)
	cursorKey [32]byte
	maximum   int
	retention time.Duration
	now       func() time.Time
	audit     audit.Appender
}

func NewService(pool *pgxpool.Pool) (*Service, error) {
	if pool == nil {
		return nil, ErrUnavailable
	}
	service := &Service{pool: pool, timelineSlots: make(chan struct{}, timelineConcurrency), timelineAdmissionWait: defaultTimelineAdmissionWait, bound: readBudgetContext, maximum: MaximumRows, retention: ArtifactRetention, now: func() time.Time { return time.Now().UTC() }, audit: audit.NewPostgresAppender()}
	if _, err := rand.Read(service.cursorKey[:]); err != nil {
		return nil, ErrUnavailable
	}
	return service, nil
}

func (service *Service) EventTypes() []string { return audit.KnownFoundationEventNames() }

func (service *Service) List(ctx context.Context) ([]HistoryItem, error) {
	if service == nil || service.pool == nil || ctx == nil {
		return nil, ErrInvalidRequest
	}
	tx, err := service.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return nil, ErrUnavailable
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if actor, ok := auth.AdmittedAgent(ctx); ok {
		if err := auth.RequireAgentGrant(ctx, tx, actor, authz.AuditExport, false); err != nil {
			return nil, err
		}
	}
	rows, err := tx.Query(ctx, `SELECT id::text, requested_by_user_id::text, format, applied_scope, row_count, maximum_rows, truncated,
		CASE WHEN cleared_at IS NULL AND expires_at > clock_timestamp() THEN 'available' ELSE 'expired' END, created_at, expires_at
		FROM audit_export_artifacts ORDER BY created_at DESC, id DESC LIMIT 100`)
	if err != nil {
		return nil, ErrUnavailable
	}
	defer rows.Close()
	items := make([]HistoryItem, 0)
	for rows.Next() {
		var item HistoryItem
		var rawScope []byte
		if err := rows.Scan(&item.ID, &item.RequesterUserID, &item.Format, &rawScope, &item.RowCount, &item.MaximumRows, &item.Truncated, &item.State, &item.CreatedAt, &item.ExpiresAt); err != nil || json.Unmarshal(rawScope, &item.Scope) != nil || !item.Scope.valid() || (item.Format != JSON && item.Format != CSV) || (item.State != Available && item.State != Expired) {
			return nil, ErrUnavailable
		}
		item.Scope = item.Scope.canonical()
		items = append(items, item)
	}
	if rows.Err() != nil {
		return nil, ErrUnavailable
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, ErrUnavailable
	}
	return items, nil
}

func (service *Service) Open(ctx context.Context, actorUserID, artifactID string) (Artifact, error) {
	if service == nil || service.pool == nil || service.audit == nil || ctx == nil || !canonicalid.Valid(actorUserID) || !canonicalid.Valid(artifactID) {
		return Artifact{}, ErrInvalidRequest
	}
	tx, err := service.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead})
	if err != nil {
		return Artifact{}, ErrUnavailable
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if actor, ok := auth.AdmittedAgent(ctx); ok {
		if actor.UserID != actorUserID {
			return Artifact{}, auth.ErrSessionUnavailable
		}
		if err := auth.RequireAgentGrant(ctx, tx, actor, authz.AuditExport, true); err != nil {
			return Artifact{}, err
		}
	}
	var artifact Artifact
	var expectedDigest []byte
	err = tx.QueryRow(ctx, `SELECT id::text, format, content, row_count, maximum_rows, truncated, evidence_digest, created_at, expires_at
		FROM audit_export_artifacts WHERE id=$1::uuid AND cleared_at IS NULL AND expires_at > clock_timestamp()`, artifactID).Scan(
		&artifact.ID, &artifact.Format, &artifact.Content, &artifact.RowCount, &artifact.MaximumRows, &artifact.Truncated, &expectedDigest, &artifact.CreatedAt, &artifact.ExpiresAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return Artifact{}, ErrNotFound
	}
	if err != nil || (artifact.Format != JSON && artifact.Format != CSV) || len(expectedDigest) != sha256.Size {
		return Artifact{}, ErrUnavailable
	}
	if !verifyArtifactEvidence(artifact, expectedDigest) {
		return Artifact{}, ErrUnavailable
	}
	artifact.EvidenceDigest = hex.EncodeToString(expectedDigest)
	if artifact.Format == CSV {
		artifact.ContentType = "text/csv"
	} else {
		artifact.ContentType = "application/json"
	}
	entry, err := audit.NewExportDownloaded(actorUserID, artifact.ID)
	if err != nil || service.audit.Append(ctx, tx, entry) != nil || tx.Commit(ctx) != nil {
		return Artifact{}, ErrUnavailable
	}
	return artifact, nil
}

func (service *Service) Export(ctx context.Context, actorUserID string, scope Scope, format Format) (Artifact, error) {
	if service == nil || service.pool == nil || ctx == nil || !canonicalid.Valid(actorUserID) || !scope.valid() || (format != JSON && format != CSV) {
		return Artifact{}, ErrInvalidRequest
	}
	scope = scope.canonical()
	if !validEventNames(scope.EventTypes) {
		return Artifact{}, ErrInvalidRequest
	}
	// The legacy retained-history export permits eventTypes and a time range.
	// Selective viewer predicates require the signed recent-window contract:
	// a returned-row cap alone never bounds a rare search over retained history.
	windowed := scope.WindowToken != ""
	if !windowed && (scope.Category != "" || scope.ActorID != "" || scope.DeviceID != "" || scope.Search != "") {
		return Artifact{}, ErrInvalidRequest
	}
	caller := ctx
	// Keep the window failure phase in the error without expanding production
	// telemetry or exposing the database error. Legacy exports are unchanged.
	fail := func(stage string, cause error) (Artifact, error) {
		if !windowed {
			return Artifact{}, ErrUnavailable
		}
		return Artifact{}, describeUnavailable(caller, ctx, stage, cause)
	}
	var phases artifactWritePhases
	if windowed {
		var cancel context.CancelFunc
		bound := service.bound
		if bound == nil {
			bound = readBudgetContext
		}
		ctx, cancel = bound(ctx)
		defer cancel()
		phases.admissionStarted = time.Now()
		release, err := service.admitTimeline(ctx)
		if err != nil {
			return Artifact{}, service.unavailable(caller, ctx, obs.ReadSurfaceAuditWindowExport, obs.ReadStageAdmission, err)
		}
		phases.admissionDone = time.Now()
		defer release()
		claims, err := service.parseWindow(scope.WindowToken, TimelineQuery{Category: scope.Category, ActorUserID: scope.ActorID, DeviceID: scope.DeviceID, Search: scope.Search, EventNames: scope.EventTypes, From: scope.From, Until: scope.Until})
		if err != nil || claims.Before != nil || scope.WindowUpper != nil || scope.WindowLower != nil || scope.WindowTruncated {
			return Artifact{}, ErrInvalidRequest
		}
		scope.WindowUpper, scope.WindowLower, scope.WindowTruncated = &claims.Upper, &claims.Lower, claims.Truncated
		phases.beginStarted = time.Now()
	}
	tx, err := service.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return fail("begin", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if windowed {
		phases.beginDone = time.Now()
	}
	if err := auth.CheckAdmittedAgent(ctx, tx, actorUserID, authz.AuditExport, true); err != nil {
		return Artifact{}, err
	}
	if windowed {
		if _, err := tx.Exec(ctx, `SET LOCAL statement_timeout = '1500ms'`); err != nil {
			return fail("configure", err)
		}
		phases.readStarted = time.Now()
	}
	events, truncated, err := readEvents(ctx, tx, scope, service.maximum)
	if err != nil {
		return fail("read", err)
	}
	if windowed {
		phases.readDone = time.Now()
	}
	// PostgreSQL stores timestamptz at microsecond precision. Normalize the
	// service clock before embedding it in the immutable artifact so the
	// serialized evidence timestamps round-trip exactly through the database.
	// Another node may judge the expiry on its own clock: skew shortens or
	// extends the day an export is kept by the same amount.
	createdAt := service.now().UTC().Truncate(time.Microsecond)
	artifact, digest, err := materialize(events, scope, format, service.maximum, truncated, createdAt, createdAt.Add(service.retention))
	if err != nil {
		return fail("materialize", err)
	}
	artifact.ID = uuid.NewString()
	scopeJSON, err := json.Marshal(scope)
	if err != nil {
		return fail("marshal-scope", err)
	}
	bulkReadID := uuid.NewString()
	if windowed {
		phases.writeStarted = time.Now()
	}
	if _, err := tx.Exec(ctx, `
		INSERT INTO audit_export_artifacts
		(id, requested_by_user_id, format, applied_scope, maximum_rows, row_count, truncated, evidence_digest, content, created_at, expires_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)`, artifact.ID, actorUserID, format, scopeJSON, artifact.MaximumRows, artifact.RowCount, artifact.Truncated, digest[:], artifact.Content, artifact.CreatedAt, artifact.ExpiresAt); err != nil {
		if !windowed {
			return Artifact{}, ErrUnavailable
		}
		writeDone := time.Now()
		failure := describeUnavailable(caller, ctx, "write-artifact", err)
		deadline, _ := ctx.Deadline() // Production always has one; a test may inject a bound without.
		phases.attachDeadlineTiming(failure, deadline, writeDone)
		return Artifact{}, failure
	}
	if _, err := tx.Exec(ctx, `
		INSERT INTO audit_export_bulk_reads
		(id, artifact_id, actor_user_id, applied_scope, maximum_rows, row_count, truncated, evidence_digest, occurred_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)`, bulkReadID, artifact.ID, actorUserID, scopeJSON, artifact.MaximumRows, artifact.RowCount, artifact.Truncated, digest[:], artifact.CreatedAt); err != nil {
		return fail("write-receipt", err)
	}
	if err := auth.RecordAgentResource(ctx, tx, artifact.ID); err != nil {
		return fail("record-resource", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return fail("commit", err)
	}
	return artifact, nil
}

func readEvents(ctx context.Context, tx pgx.Tx, scope Scope, maximum int) ([]Event, bool, error) {
	eventTypes := matchingEventTypes(scope.Category, scope.Search, scope.EventTypes...)
	if len(eventTypes) == 0 && (scope.Search != "" || scope.Category != "" || len(scope.EventTypes) != 0) {
		return []Event{}, false, nil
	}
	if scope.WindowUpper != nil {
		return readWindowEvents(ctx, tx, scope, maximum, eventTypes)
	}
	rows, err := tx.Query(ctx, `
		SELECT id::text, event_type,
		       CASE WHEN actor_user_id IS NULL THEN NULL ELSE actor_user_id::text END,
		       CASE WHEN actor_device_id IS NULL THEN NULL ELSE actor_device_id::text END,
		       CASE WHEN subject_id IS NULL THEN NULL ELSE subject_id::text END,
		       occurred_at, data
		FROM audit_events
		WHERE ($1::timestamptz IS NULL OR occurred_at >= $1)
		  AND ($2::timestamptz IS NULL OR occurred_at < $2)
		  AND (cardinality($3::text[]) = 0 OR event_type = ANY($3::text[]))
		  AND ($5::text = '' OR split_part(event_type, '.', 1) = $5)
		  AND ($6::text = '' OR actor_user_id = NULLIF($6, '')::uuid OR actor_device_id = NULLIF($6, '')::uuid)
		  AND ($8::text = '' OR event_type = ANY($7::text[]))
		ORDER BY occurred_at, id
		LIMIT $4`, rangeBound(scope.From), rangeBound(scope.Until), scope.EventTypes, maximum+1, scope.Category, scope.ActorID, matchingEventTypes("", scope.Search), scope.Search)
	if err != nil {
		return nil, false, err
	}
	defer rows.Close()
	events := make([]Event, 0, maximum+1)
	for rows.Next() {
		var event Event
		if err := rows.Scan(&event.ID, &event.EventType, &event.ActorUserID, &event.ActorDeviceID, &event.SubjectID, &event.OccurredAt, &event.Data); err != nil {
			return nil, false, err
		}
		events = append(events, event)
	}
	if err := rows.Err(); err != nil {
		return nil, false, err
	}
	truncated := len(events) > maximum
	if truncated {
		events = events[:maximum]
	}
	return events, truncated, nil
}

func readWindowEvents(ctx context.Context, tx pgx.Tx, scope Scope, maximum int, eventTypes []string) ([]Event, bool, error) {
	rows, err := tx.Query(ctx, `WITH recent AS MATERIALIZED (
		SELECT id,event_type,actor_user_id,actor_device_id,subject_id,occurred_at,data FROM audit_events
		WHERE (occurred_at,id) <= ($1,$2::uuid) AND (occurred_at,id) >= ($3,$4::uuid)
		ORDER BY occurred_at DESC,id DESC LIMIT $5
	), selected AS MATERIALIZED (
		SELECT * FROM recent WHERE event_type = ANY($6::text[]) AND `+eventActorFilterSQL+`
		AND ($9::text = '' OR actor_device_id = NULLIF($9, '')::uuid OR subject_id = NULLIF($9, '')::uuid)
		ORDER BY occurred_at DESC,id DESC LIMIT $8
	) SELECT selected.id::text, selected.event_type, selected.actor_user_id::text, selected.actor_device_id::text,
		selected.subject_id::text, selected.occurred_at, selected.data, `+eventNameFieldsSQL+`
	FROM selected `+eventNameJoinsSQL+` ORDER BY selected.occurred_at DESC, selected.id DESC`, scope.WindowUpper.At, scope.WindowUpper.ID,
		scope.WindowLower.At, scope.WindowLower.ID, TimelineWindowSize, eventTypes, scope.ActorID, maximum+1, scope.DeviceID)
	if err != nil {
		return nil, false, err
	}
	defer rows.Close()
	events := make([]Event, 0)
	for rows.Next() {
		var event Event
		if err := rows.Scan(&event.ID, &event.EventType, &event.ActorUserID, &event.ActorDeviceID, &event.SubjectID, &event.OccurredAt, &event.Data,
			&event.ActorUserName, &event.ActorDeviceName, &event.SubjectName, &event.SubjectKind); err != nil {
			return nil, false, err
		}
		events = append(events, event)
	}
	if err := rows.Err(); err != nil {
		return nil, false, err
	}
	truncated := len(events) > maximum
	if truncated {
		events = events[:maximum]
	}
	return events, truncated, nil
}

type envelope struct {
	SchemaVersion  int       `json:"schemaVersion"`
	Scope          Scope     `json:"scope"`
	MaximumRows    int       `json:"maximumRows"`
	RowCount       int       `json:"rowCount"`
	Truncated      bool      `json:"truncated"`
	Redaction      string    `json:"redaction"`
	EvidenceDigest string    `json:"evidenceDigest"`
	CreatedAt      time.Time `json:"createdAt"`
	ExpiresAt      time.Time `json:"expiresAt"`
	Rows           []Event   `json:"rows"`
}

type digestDocument struct {
	SchemaVersion int       `json:"schemaVersion"`
	Scope         Scope     `json:"scope"`
	MaximumRows   int       `json:"maximumRows"`
	RowCount      int       `json:"rowCount"`
	Truncated     bool      `json:"truncated"`
	Redaction     string    `json:"redaction"`
	CreatedAt     time.Time `json:"createdAt"`
	ExpiresAt     time.Time `json:"expiresAt"`
	Rows          []Event   `json:"rows"`
}

func materialize(events []Event, scope Scope, format Format, maximum int, truncated bool, createdAt, expiresAt time.Time) (Artifact, [32]byte, error) {
	redacted := make([]Event, len(events))
	for index, event := range events {
		redacted[index] = event
		redacted[index].OccurredAt = event.OccurredAt.UTC()
		redacted[index].Data = redact(event.Data)
	}
	metadata := envelope{SchemaVersion: 1, Scope: scope, MaximumRows: maximum, RowCount: len(redacted), Truncated: truncated, Redaction: "Sensitive values are replaced with [redacted].", CreatedAt: createdAt, ExpiresAt: expiresAt, Rows: redacted}
	var content []byte
	var digest [sha256.Size]byte
	var digestText, contentType string
	var err error
	if format == JSON {
		content, digest, err = materializeJSON(metadata)
		digestText = hex.EncodeToString(digest[:])
		contentType = "application/json"
	} else {
		document := digestDocument{metadata.SchemaVersion, metadata.Scope, metadata.MaximumRows, metadata.RowCount, metadata.Truncated, metadata.Redaction, metadata.CreatedAt, metadata.ExpiresAt, metadata.Rows}
		canonicalRows, marshalErr := json.Marshal(document)
		if marshalErr != nil {
			return Artifact{}, [32]byte{}, marshalErr
		}
		digest = sha256.Sum256(canonicalRows)
		digestText = hex.EncodeToString(digest[:])
		metadata.EvidenceDigest = digestText
		content, err = materializeCSV(metadata)
		contentType = "text/csv"
	}
	if err != nil {
		return Artifact{}, [32]byte{}, err
	}
	return Artifact{Format: format, Content: content, ContentType: contentType, RowCount: len(redacted), MaximumRows: maximum, Truncated: truncated, EvidenceDigest: digestText, CreatedAt: createdAt, ExpiresAt: expiresAt}, digest, nil
}

func materializeJSON(metadata envelope) ([]byte, [sha256.Size]byte, error) {
	const placeholder = "0000000000000000000000000000000000000000000000000000000000000000"
	const memberPrefix = `,"evidenceDigest":"`
	const member = memberPrefix + placeholder + `"`
	metadata.EvidenceDigest = placeholder
	content, err := json.Marshal(metadata)
	if err != nil {
		return nil, [sha256.Size]byte{}, err
	}

	// Version 1's digest document is the same JSON without the evidenceDigest
	// member. Its first occurrence is in the envelope header: earlier fields
	// are scalars or the closed Scope type and quoted strings escape the marker.
	// Omit the member and its leading comma from the hash, then fill its slot.
	start := bytes.Index(content, []byte(member))
	if start < 0 {
		return nil, [sha256.Size]byte{}, errors.New("audit export JSON missing evidence digest slot")
	}
	end := start + len(member)
	hash := sha256.New()
	_, _ = hash.Write(content[:start])
	_, _ = hash.Write(content[end:])
	var digest [sha256.Size]byte
	_ = hash.Sum(digest[:0])
	hex.Encode(content[start+len(memberPrefix):end-1], digest[:])
	return content, digest, nil
}

func verifyArtifactEvidence(artifact Artifact, expectedDigest []byte) bool {
	if len(expectedDigest) != sha256.Size || len(artifact.Content) == 0 {
		return false
	}
	var metadata envelope
	var err error
	switch artifact.Format {
	case JSON:
		err = json.Unmarshal(artifact.Content, &metadata)
	case CSV:
		metadata, err = parseCSVEnvelope(artifact.Content)
	default:
		return false
	}
	if err != nil || metadata.SchemaVersion != 1 || metadata.MaximumRows != artifact.MaximumRows || metadata.RowCount != artifact.RowCount || metadata.Truncated != artifact.Truncated || !metadata.CreatedAt.Equal(artifact.CreatedAt) || !metadata.ExpiresAt.Equal(artifact.ExpiresAt) || len(metadata.Rows) != artifact.RowCount {
		return false
	}
	disclosedDigest, err := hex.DecodeString(metadata.EvidenceDigest)
	if err != nil || len(disclosedDigest) != sha256.Size || subtle.ConstantTimeCompare(disclosedDigest, expectedDigest) != 1 {
		return false
	}
	var canonicalContent []byte
	if artifact.Format == JSON {
		canonicalContent, err = json.Marshal(metadata)
	} else {
		canonicalContent, err = materializeCSV(metadata)
	}
	if err != nil {
		return false
	}
	actualContentDigest := sha256.Sum256(artifact.Content)
	canonicalContentDigest := sha256.Sum256(canonicalContent)
	if subtle.ConstantTimeCompare(actualContentDigest[:], canonicalContentDigest[:]) != 1 {
		return false
	}
	canonical, err := json.Marshal(digestDocument{metadata.SchemaVersion, metadata.Scope, metadata.MaximumRows, metadata.RowCount, metadata.Truncated, metadata.Redaction, metadata.CreatedAt, metadata.ExpiresAt, metadata.Rows})
	if err != nil {
		return false
	}
	actualDigest := sha256.Sum256(canonical)
	return subtle.ConstantTimeCompare(actualDigest[:], expectedDigest) == 1
}

func parseCSVEnvelope(content []byte) (envelope, error) {
	reader := csv.NewReader(bytes.NewReader(content))
	reader.FieldsPerRecord = -1
	records, err := reader.ReadAll()
	if err != nil || len(records) < 10 {
		return envelope{}, errors.New("invalid audit export CSV")
	}
	values := map[string]string{}
	for index, key := range []string{"schemaVersion", "maximumRows", "rowCount", "truncated", "redaction", "evidenceDigest", "createdAt", "expiresAt", "scope"} {
		if len(records[index]) != 2 || records[index][0] != key {
			return envelope{}, errors.New("invalid audit export CSV metadata")
		}
		values[key] = records[index][1]
	}
	named := equalStrings(records[9], append(csvEventHeader(), "names"))
	if !named && !equalStrings(records[9], csvEventHeader()) {
		return envelope{}, errors.New("invalid audit export CSV framing")
	}
	metadata := envelope{EvidenceDigest: values["evidenceDigest"], Redaction: values["redaction"]}
	if metadata.SchemaVersion, err = strconv.Atoi(values["schemaVersion"]); err != nil {
		return envelope{}, err
	}
	if metadata.MaximumRows, err = strconv.Atoi(values["maximumRows"]); err != nil {
		return envelope{}, err
	}
	if metadata.RowCount, err = strconv.Atoi(values["rowCount"]); err != nil {
		return envelope{}, err
	}
	if metadata.Truncated, err = strconv.ParseBool(values["truncated"]); err != nil {
		return envelope{}, err
	}
	if metadata.CreatedAt, err = time.Parse(time.RFC3339Nano, values["createdAt"]); err != nil {
		return envelope{}, err
	}
	if metadata.ExpiresAt, err = time.Parse(time.RFC3339Nano, values["expiresAt"]); err != nil || json.Unmarshal([]byte(values["scope"]), &metadata.Scope) != nil {
		return envelope{}, errors.New("invalid audit export CSV scope")
	}
	metadata.Rows = make([]Event, 0, len(records)-10)
	for _, record := range records[10:] {
		if len(record) != len(records[9]) || !json.Valid([]byte(record[6])) {
			return envelope{}, errors.New("invalid audit export CSV row")
		}
		occurredAt, err := time.Parse(time.RFC3339Nano, record[5])
		if err != nil {
			return envelope{}, err
		}
		event := Event{ID: record[0], EventType: record[1], ActorUserID: csvNullable(record[2]), ActorDeviceID: csvNullable(record[3]), SubjectID: csvNullable(record[4]), OccurredAt: occurredAt, Data: json.RawMessage(record[6])}
		if named && json.Unmarshal([]byte(record[7]), &event.Names) != nil {
			return envelope{}, errors.New("invalid audit export CSV names")
		}
		metadata.Rows = append(metadata.Rows, event)
	}
	return metadata, nil
}

func csvNullable(value string) *string {
	if value == "null" {
		return nil
	}
	return &value
}

func equalStrings(left, right []string) bool {
	if len(left) != len(right) {
		return false
	}
	for index := range left {
		if left[index] != right[index] {
			return false
		}
	}
	return true
}

func csvEventHeader() []string {
	return []string{"id", "eventType", "actorUserId", "actorDeviceId", "subjectId", "occurredAt", "data"}
}

func materializeCSV(metadata envelope) ([]byte, error) {
	var output bytes.Buffer
	writer := csv.NewWriter(&output)
	metadataRows := [][]string{
		{"schemaVersion", strconv.Itoa(metadata.SchemaVersion)}, {"maximumRows", strconv.Itoa(metadata.MaximumRows)},
		{"rowCount", strconv.Itoa(metadata.RowCount)}, {"truncated", strconv.FormatBool(metadata.Truncated)},
		{"redaction", metadata.Redaction}, {"evidenceDigest", metadata.EvidenceDigest},
		{"createdAt", metadata.CreatedAt.Format(time.RFC3339Nano)}, {"expiresAt", metadata.ExpiresAt.Format(time.RFC3339Nano)},
	}
	scopeJSON, err := json.Marshal(metadata.Scope)
	if err != nil {
		return nil, err
	}
	metadataRows = append(metadataRows, []string{"scope", string(scopeJSON)}, []string{})
	for _, row := range metadataRows {
		if err := writer.Write(row); err != nil {
			return nil, err
		}
	}
	header := csvEventHeader()
	named := false
	for _, event := range metadata.Rows {
		if event.Names != (Names{}) {
			named = true
			header = append(header, "names")
			break
		}
	}
	if err := writer.Write(header); err != nil {
		return nil, err
	}
	for _, event := range metadata.Rows {
		record := []string{event.ID, event.EventType, nullable(event.ActorUserID), nullable(event.ActorDeviceID), nullable(event.SubjectID), event.OccurredAt.Format(time.RFC3339Nano), string(event.Data)}
		if named {
			// A JSON object cell cannot be interpreted as a spreadsheet formula.
			names, err := json.Marshal(event.Names)
			if err != nil {
				return nil, err
			}
			record = append(record, string(names))
		}
		if err := writer.Write(record); err != nil {
			return nil, err
		}
	}
	writer.Flush()
	return output.Bytes(), writer.Error()
}

// Redact returns raw with every sensitive member replaced, by key name and
// payload path, with the rules the audit export uses. The continuous stream
// (internal/auditstream) sends its events through it, so a stream and a
// download disclose the same fields.
func Redact(raw json.RawMessage) json.RawMessage { return redact(raw) }

func redact(raw json.RawMessage) json.RawMessage {
	var value any
	if err := json.Unmarshal(raw, &value); err != nil {
		return json.RawMessage("null")
	}
	redactValue(value, 0)
	result, err := json.Marshal(value)
	if err != nil {
		return json.RawMessage("null")
	}
	return result
}

// redactValue redacts by key name (with the value's JSON kind) and by payload
// path: a certificate or key member of an object whose own PayloadType names a
// certificate payload. Audit data has no surface payload type, so only an
// object's own PayloadType counts. The items of an inline declarations member
// (BMC-0434) are decoded and redacted with the same rules; one that does not
// decode is redacted whole. depth counts inline declarations entered.
func redactValue(value any, depth int) {
	switch typed := value.(type) {
	case map[string]any:
		payloadType := PayloadTypeOf(typed)
		for key, child := range typed {
			switch {
			case SensitiveMember(key, ValueKind(child)) || SensitivePath(payloadType, key):
				typed[key] = "[redacted]"
			case SensitiveInline(payloadType, key):
				typed[key], _ = MaskInlineDeclarations(child, "[redacted]", depth, func(object map[string]any, depth int) bool {
					redactValue(object, depth)
					return false
				})
			default:
				redactValue(child, depth)
			}
		}
	case []any:
		for _, child := range typed {
			redactValue(child, depth)
		}
	}
}

func (scope Scope) valid() bool {
	if !validAuditRange(scope.From, scope.Until) || (scope.DeviceID != "" && !canonicalid.Valid(scope.DeviceID)) {
		return false
	}
	if len(scope.EventTypes) > len(audit.KnownFoundationEventNames()) {
		return false
	}
	for _, eventType := range scope.EventTypes {
		if strings.TrimSpace(eventType) == "" || len(eventType) > 128 {
			return false
		}
	}
	if len(scope.Search) > 100 || len(scope.Category) > 64 || !validAuditActor(scope.ActorID) || len(scope.WindowToken) > 4096 || (scope.WindowToken == "" && (scope.WindowUpper != nil || scope.WindowLower != nil || scope.WindowTruncated)) {
		return false
	}
	for _, c := range scope.Category {
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
			return false
		}
	}
	return true
}

func (scope Scope) canonical() Scope {
	scope.Search = strings.TrimSpace(scope.Search)
	seen := make(map[string]struct{}, len(scope.EventTypes))
	result := make([]string, 0, len(scope.EventTypes))
	for _, eventType := range scope.EventTypes {
		if _, exists := seen[eventType]; !exists {
			seen[eventType] = struct{}{}
			result = append(result, eventType)
		}
	}
	sort.Strings(result)
	scope.EventTypes = result
	if scope.From != nil {
		value := scope.From.UTC()
		scope.From = &value
	}
	if scope.Until != nil {
		value := scope.Until.UTC()
		scope.Until = &value
	}
	return scope
}

func nullable(value *string) string {
	if value == nil {
		return "null"
	}
	return *value
}

func Filename(artifact Artifact) string {
	return fmt.Sprintf("brewmdm-audit-%s.%s", artifact.CreatedAt.Format("20060102T150405Z"), artifact.Format)
}

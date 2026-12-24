// Package commandanalyticsexport materializes bounded command-analytics evidence.
package commandanalyticsexport

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	MaximumDeviceIDs  = 100
	MaximumRows       = 10_000
	ArtifactRetention = 24 * time.Hour
)

var (
	ErrInvalidRequest = errors.New("command analytics export request is invalid")
	ErrUnavailable    = errors.New("command analytics export is unavailable")
)

type Format string

const (
	JSON Format = "json"
	CSV  Format = "csv"
)

type Scope struct {
	DeviceIDs []string   `json:"deviceIds"`
	From      *time.Time `json:"from,omitempty"`
	Until     *time.Time `json:"until,omitempty"`
}

type Artifact struct {
	ID              string    `json:"id"`
	Format          Format    `json:"format"`
	Content         []byte    `json:"-"`
	ContentType     string    `json:"contentType"`
	RowCount        int       `json:"rowCount"`
	MaximumRows     int       `json:"maximumRows"`
	Truncated       bool      `json:"truncated"`
	SourceTruncated bool      `json:"sourceTruncated"`
	EvidenceDigest  string    `json:"evidenceDigest"`
	CreatedAt       time.Time `json:"createdAt"`
	ExpiresAt       time.Time `json:"expiresAt"`
}

// Row is one aggregate counter, or a window with no counters where the
// counter fields are null. It contains no raw command arguments or payloads.
type Row struct {
	DeviceID        string     `json:"deviceId"`
	WindowStartedAt time.Time  `json:"windowStartedAt"`
	WindowEndedAt   time.Time  `json:"windowEndedAt"`
	Truncated       bool       `json:"truncated"`
	Subcommand      *string    `json:"subcommand"`
	ArgumentShape   *string    `json:"argumentShape"`
	InvocationCount *int64     `json:"invocationCount"`
	LastRunAt       *time.Time `json:"lastRunAt"`
}

type Service struct {
	pool      *pgxpool.Pool
	maximum   int
	retention time.Duration
	now       func() time.Time
}

func NewService(pool *pgxpool.Pool) (*Service, error) {
	if pool == nil {
		return nil, ErrUnavailable
	}
	return &Service{pool: pool, maximum: MaximumRows, retention: ArtifactRetention, now: func() time.Time { return time.Now().UTC() }}, nil
}

func (service *Service) Export(ctx context.Context, actorUserID string, scope Scope, format Format) (Artifact, error) {
	if service == nil || service.pool == nil || service.now == nil || ctx == nil || !validUUID(actorUserID) || !scope.valid() || (format != JSON && format != CSV) {
		return Artifact{}, ErrInvalidRequest
	}
	scope = scope.canonical()
	tx, err := service.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return Artifact{}, ErrUnavailable
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := auth.CheckAdmittedAgent(ctx, tx, actorUserID, authz.CommandsRead, true); err != nil {
		return Artifact{}, err
	}
	// Expiry is stamped and compared on node clocks. Skew shortens or extends
	// the day an export is kept by the same amount, and one deleted early can
	// be made again.
	if _, err := tx.Exec(ctx, `DELETE FROM command_analytics_export_artifacts WHERE expires_at <= $1`, service.now().UTC()); err != nil {
		return Artifact{}, ErrUnavailable
	}
	rows, truncated, sourceTruncated, err := readRows(ctx, tx, scope, service.maximum)
	if err != nil {
		return Artifact{}, ErrUnavailable
	}
	createdAt := service.now().UTC()
	artifact, digest, err := materialize(rows, scope, format, service.maximum, truncated, sourceTruncated, createdAt, createdAt.Add(service.retention))
	if err != nil {
		return Artifact{}, ErrUnavailable
	}
	artifact.ID = uuid.NewString()
	scopeJSON, err := json.Marshal(scope)
	if err != nil {
		return Artifact{}, ErrUnavailable
	}
	bulkReadID := uuid.NewString()
	if _, err := tx.Exec(ctx, `
		INSERT INTO command_analytics_export_artifacts
		(id, requested_by_user_id, format, applied_scope, maximum_rows, row_count, truncated, source_truncated, evidence_digest, content, created_at, expires_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)`, artifact.ID, actorUserID, format, scopeJSON, artifact.MaximumRows, artifact.RowCount, artifact.Truncated, artifact.SourceTruncated, digest[:], artifact.Content, artifact.CreatedAt, artifact.ExpiresAt); err != nil {
		return Artifact{}, ErrUnavailable
	}
	if _, err := tx.Exec(ctx, `
		INSERT INTO command_analytics_export_bulk_reads
		(id, artifact_id, actor_user_id, applied_scope, maximum_rows, row_count, truncated, source_truncated, evidence_digest, occurred_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`, bulkReadID, artifact.ID, actorUserID, scopeJSON, artifact.MaximumRows, artifact.RowCount, artifact.Truncated, artifact.SourceTruncated, digest[:], artifact.CreatedAt); err != nil {
		return Artifact{}, ErrUnavailable
	}
	if err := auth.RecordAgentResource(ctx, tx, artifact.ID); err != nil {
		return Artifact{}, ErrUnavailable
	}
	if err := tx.Commit(ctx); err != nil {
		return Artifact{}, ErrUnavailable
	}
	return artifact, nil
}

func readRows(ctx context.Context, tx pgx.Tx, scope Scope, maximum int) ([]Row, bool, bool, error) {
	if maximum <= 0 {
		return nil, false, false, ErrInvalidRequest
	}
	deviceIDs := make([]uuid.UUID, len(scope.DeviceIDs))
	for index, deviceID := range scope.DeviceIDs {
		deviceIDs[index], _ = canonicalid.Read(deviceID)
	}
	result, err := tx.Query(ctx, `
		SELECT w.device_id::text, w.window_started_at, w.window_ended_at, w.truncated,
		       c.subcommand, c.argument_shape, c.invocation_count, c.last_run_at
		FROM command_analytics_windows AS w
		LEFT JOIN command_analytics_counters AS c USING (device_id, window_started_at, window_ended_at)
		WHERE w.device_id = ANY($1::uuid[])
		  AND ($2::timestamptz IS NULL OR w.window_started_at >= $2)
		  AND ($3::timestamptz IS NULL OR w.window_ended_at < $3)
		ORDER BY w.window_started_at, w.window_ended_at, w.device_id, c.subcommand, c.argument_shape
		LIMIT $4`, deviceIDs, scope.From, scope.Until, maximum+1)
	if err != nil {
		return nil, false, false, err
	}
	defer result.Close()
	rows := make([]Row, 0, maximum+1)
	for result.Next() {
		var row Row
		if err := result.Scan(&row.DeviceID, &row.WindowStartedAt, &row.WindowEndedAt, &row.Truncated, &row.Subcommand, &row.ArgumentShape, &row.InvocationCount, &row.LastRunAt); err != nil {
			return nil, false, false, err
		}
		row.WindowStartedAt = row.WindowStartedAt.UTC()
		row.WindowEndedAt = row.WindowEndedAt.UTC()
		if row.LastRunAt != nil {
			lastRunAt := row.LastRunAt.UTC()
			row.LastRunAt = &lastRunAt
		}
		if row.Subcommand == nil || row.ArgumentShape == nil || row.InvocationCount == nil || row.LastRunAt == nil {
			if row.Subcommand != nil || row.ArgumentShape != nil || row.InvocationCount != nil || row.LastRunAt != nil {
				return nil, false, false, ErrUnavailable
			}
		} else if *row.InvocationCount <= 0 {
			return nil, false, false, ErrUnavailable
		}
		rows = append(rows, row)
	}
	if err := result.Err(); err != nil {
		return nil, false, false, err
	}
	truncated := len(rows) > maximum
	if truncated {
		rows = rows[:maximum]
	}
	sourceTruncated := false
	for _, row := range rows {
		sourceTruncated = sourceTruncated || row.Truncated
	}
	return rows, truncated, sourceTruncated, nil
}

type envelope struct {
	SchemaVersion   int       `json:"schemaVersion"`
	Scope           Scope     `json:"scope"`
	MaximumRows     int       `json:"maximumRows"`
	RowCount        int       `json:"rowCount"`
	Truncated       bool      `json:"truncated"`
	SourceTruncated bool      `json:"sourceTruncated"`
	EvidenceDigest  string    `json:"evidenceDigest"`
	CreatedAt       time.Time `json:"createdAt"`
	ExpiresAt       time.Time `json:"expiresAt"`
	Rows            []Row     `json:"rows"`
}

func materialize(rows []Row, scope Scope, format Format, maximum int, truncated, sourceTruncated bool, createdAt, expiresAt time.Time) (Artifact, [sha256.Size]byte, error) {
	digestDocument := struct {
		SchemaVersion   int       `json:"schemaVersion"`
		Scope           Scope     `json:"scope"`
		MaximumRows     int       `json:"maximumRows"`
		RowCount        int       `json:"rowCount"`
		Truncated       bool      `json:"truncated"`
		SourceTruncated bool      `json:"sourceTruncated"`
		CreatedAt       time.Time `json:"createdAt"`
		ExpiresAt       time.Time `json:"expiresAt"`
		Rows            []Row     `json:"rows"`
	}{1, scope, maximum, len(rows), truncated, sourceTruncated, createdAt, expiresAt, rows}
	canonicalEvidence, err := json.Marshal(digestDocument)
	if err != nil {
		return Artifact{}, [sha256.Size]byte{}, err
	}
	digest := sha256.Sum256(canonicalEvidence)
	digestText := hex.EncodeToString(digest[:])
	metadata := envelope{1, scope, maximum, len(rows), truncated, sourceTruncated, digestText, createdAt, expiresAt, rows}
	var content []byte
	var contentType string
	if format == JSON {
		content, err = json.Marshal(metadata)
		contentType = "application/json"
	} else {
		content, err = materializeCSV(metadata)
		contentType = "text/csv"
	}
	if err != nil {
		return Artifact{}, [sha256.Size]byte{}, err
	}
	return Artifact{Format: format, Content: content, ContentType: contentType, RowCount: len(rows), MaximumRows: maximum, Truncated: truncated, SourceTruncated: sourceTruncated, EvidenceDigest: digestText, CreatedAt: createdAt, ExpiresAt: expiresAt}, digest, nil
}

func materializeCSV(metadata envelope) ([]byte, error) {
	var output bytes.Buffer
	writer := csv.NewWriter(&output)
	scopeJSON, err := json.Marshal(metadata.Scope)
	if err != nil {
		return nil, err
	}
	for _, row := range [][]string{
		{"schemaVersion", strconv.Itoa(metadata.SchemaVersion)},
		{"maximumRows", strconv.Itoa(metadata.MaximumRows)},
		{"rowCount", strconv.Itoa(metadata.RowCount)},
		{"truncated", strconv.FormatBool(metadata.Truncated)},
		{"sourceTruncated", strconv.FormatBool(metadata.SourceTruncated)},
		{"evidenceDigest", metadata.EvidenceDigest},
		{"createdAt", metadata.CreatedAt.Format(time.RFC3339Nano)},
		{"expiresAt", metadata.ExpiresAt.Format(time.RFC3339Nano)},
		{"scope", string(scopeJSON)},
		{},
		{"deviceId", "windowStartedAt", "windowEndedAt", "truncated", "subcommand", "argumentShape", "invocationCount", "lastRunAt"},
	} {
		if err := writer.Write(row); err != nil {
			return nil, err
		}
	}
	for _, row := range metadata.Rows {
		if err := writer.Write([]string{row.DeviceID, row.WindowStartedAt.Format(time.RFC3339Nano), row.WindowEndedAt.Format(time.RFC3339Nano), strconv.FormatBool(row.Truncated), nullable(row.Subcommand), nullable(row.ArgumentShape), nullableInt(row.InvocationCount), nullableTime(row.LastRunAt)}); err != nil {
			return nil, err
		}
	}
	writer.Flush()
	return output.Bytes(), writer.Error()
}

func Filename(artifact Artifact) string {
	return fmt.Sprintf("brewmdm-command-analytics-%s.%s", artifact.CreatedAt.Format("20060102T150405Z"), artifact.Format)
}

func nullable(value *string) string {
	if value == nil {
		return "null"
	}
	return *value
}

func nullableInt(value *int64) string {
	if value == nil {
		return "null"
	}
	return strconv.FormatInt(*value, 10)
}

func nullableTime(value *time.Time) string {
	if value == nil {
		return "null"
	}
	return value.Format(time.RFC3339Nano)
}

func validUUID(value string) bool { return canonicalid.Valid(value) }

func (scope Scope) valid() bool {
	if len(scope.DeviceIDs) == 0 || len(scope.DeviceIDs) > MaximumDeviceIDs ||
		(scope.From != nil && scope.Until != nil && !scope.From.Before(*scope.Until)) {
		return false
	}
	for _, deviceID := range scope.DeviceIDs {
		if !canonicalid.Valid(deviceID) {
			return false
		}
	}
	return true
}

// Valid reports whether a scope has an explicit, bounded device set and
// non-inverted optional UTC-compatible time bounds.
func (scope Scope) Valid() bool { return scope.valid() }

func (scope Scope) canonical() Scope {
	seen := make(map[string]struct{}, len(scope.DeviceIDs))
	deviceIDs := make([]string, 0, len(scope.DeviceIDs))
	for _, deviceID := range scope.DeviceIDs {
		if _, exists := seen[deviceID]; !exists {
			seen[deviceID] = struct{}{}
			deviceIDs = append(deviceIDs, deviceID)
		}
	}
	sort.Strings(deviceIDs)
	scope.DeviceIDs = deviceIDs
	if scope.From != nil {
		from := scope.From.UTC()
		scope.From = &from
	}
	if scope.Until != nil {
		until := scope.Until.UTC()
		scope.Until = &until
	}
	return scope
}

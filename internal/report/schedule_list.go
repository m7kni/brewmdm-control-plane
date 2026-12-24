package report

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
)

type normalizedScheduleListQuery struct {
	Search    string                `json:"search"`
	Type      Type                  `json:"type"`
	Sort      ScheduleSort          `json:"sort"`
	Direction ScheduleSortDirection `json:"direction"`
}

type scheduleListCursor struct {
	QueryFingerprint string `json:"queryFingerprint"`
	SortValue        string `json:"sortValue"`
	ID               string `json:"id"`
}

func parseScheduleListCursor(value string, maximumBytes uint64) (scheduleListCursor, error) {
	if value == "" {
		return scheduleListCursor{}, nil
	}
	if uint64(len(value)) > maximumBytes {
		return scheduleListCursor{}, ErrInvalidInput
	}
	raw, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil || base64.RawURLEncoding.EncodeToString(raw) != value {
		return scheduleListCursor{}, ErrInvalidInput
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	var cursor scheduleListCursor
	if decoder.Decode(&cursor) != nil {
		return scheduleListCursor{}, ErrInvalidInput
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return scheduleListCursor{}, ErrInvalidInput
	}
	if !validScheduleListQueryFingerprint(cursor.QueryFingerprint) {
		return scheduleListCursor{}, ErrInvalidInput
	}
	parsed, err := time.Parse(time.RFC3339Nano, cursor.SortValue)
	if err != nil || parsed.Location() != time.UTC || parsed.Format(time.RFC3339Nano) != cursor.SortValue {
		return scheduleListCursor{}, ErrInvalidInput
	}
	if !canonicalid.Valid(cursor.ID) {
		return scheduleListCursor{}, ErrInvalidInput
	}
	canonical, err := json.Marshal(cursor)
	if err != nil || base64.RawURLEncoding.EncodeToString(canonical) != value {
		return scheduleListCursor{}, ErrInvalidInput
	}
	return cursor, nil
}

func encodeScheduleListCursor(query normalizedScheduleListQuery, last ScheduleView) (string, error) {
	value := last.CreatedAt
	if last.ID == "" || value.IsZero() || value.Location() != time.UTC {
		return "", ErrInvalidInput
	}
	raw, err := json.Marshal(scheduleListCursor{QueryFingerprint: scheduleListQueryFingerprint(query), SortValue: value.UTC().Format(time.RFC3339Nano), ID: last.ID})
	if err != nil {
		return "", fmt.Errorf("%w: schedule list cursor", ErrUnavailable)
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil
}

func scheduleListQueryFingerprint(query normalizedScheduleListQuery) string {
	hash := sha256.New()
	for _, field := range []string{
		"brewmdm/report-schedule-list-query/v1",
		query.Search,
		string(query.Type),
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

func validScheduleListQueryFingerprint(value string) bool {
	decoded, err := base64.RawURLEncoding.DecodeString(value)
	return err == nil && len(decoded) == sha256.Size && base64.RawURLEncoding.EncodeToString(decoded) == value
}

func scheduleListStatement(query normalizedScheduleListQuery) string {
	direction := "ASC"
	comparison := ">"
	if query.Direction == ScheduleSortDescending {
		direction, comparison = "DESC", "<"
	}
	return fmt.Sprintf(`
SELECT id::text,`+scheduleTimingColumns+`,window_seconds,attach_csv,next_due_at,created_at,updated_at
FROM report_schedules schedule
WHERE deleted_at IS NULL
  AND ($1::text = '' OR EXISTS (SELECT 1 FROM report_schedule_types type WHERE type.schedule_id = schedule.id AND type.report_type = $1))
  AND ($2::text = '' OR schedule.id::text ILIKE ('%%' || $2 || '%%') ESCAPE '\'
       OR EXISTS (SELECT 1 FROM report_schedule_types type WHERE type.schedule_id = schedule.id AND type.report_type::text ILIKE ('%%' || $2 || '%%') ESCAPE '\')
       OR EXISTS (SELECT 1 FROM report_schedule_recipients recipient WHERE recipient.schedule_id = schedule.id AND recipient.email_identity_id::text ILIKE ('%%' || $2 || '%%') ESCAPE '\'))
  AND ($3::timestamptz IS NULL OR (schedule.%s, schedule.id) %s ($3::timestamptz, $4::uuid))
ORDER BY schedule.%s %s, schedule.id %s
	LIMIT $5`, "created_at", comparison, "created_at", direction, direction)
}

func scheduleListArguments(query normalizedScheduleListQuery, cursor scheduleListCursor, limit int) []any {
	var value any
	var id any
	if cursor.ID != "" {
		parsed, _ := time.Parse(time.RFC3339Nano, cursor.SortValue)
		value, id = parsed.UTC(), cursor.ID
	}
	return []any{string(query.Type), escapeScheduleListSearch(query.Search), value, id, limit}
}

func escapeScheduleListSearch(value string) string {
	replacer := strings.NewReplacer("\\", "\\\\", "%", "\\%", "_", "\\_")
	return replacer.Replace(value)
}

package declarative

import (
	"context"
	"encoding/json"
	"strconv"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/statusfacts"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/validationtarget"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
)

const MigrationStatePath = "migration-assistant.state"
const MigrationReportPath = "migration-assistant.report"

// MigrationProgress is a closed, privacy-minimised READ projection, not a new
// durable typed-facts version. Counts are decimal strings to preserve integer
// precision in browsers. Unknown keys, user names and error descriptions never
// leave this boundary. The raw accepted report remains in its existing store.
type MigrationProgress struct {
	Status             string     `json:"status"`
	State              *string    `json:"state,omitempty"`
	CompletedDataSize  *string    `json:"completedDataSize,omitempty"`
	TotalDataSize      *string    `json:"totalDataSize,omitempty"`
	CompletedFileCount *string    `json:"completedFileCount,omitempty"`
	TotalFileCount     *string    `json:"totalFileCount,omitempty"`
	StartTime          *time.Time `json:"startTime,omitempty"`
	CompletionTime     *time.Time `json:"completionTime,omitempty"`
	ErrorCount         *int       `json:"errorCount,omitempty"`
}
type MigrationProgressFact struct {
	Path       string
	Value      MigrationProgress
	ObservedAt time.Time
}

// ReadMigrationProgress binds each retained fact AND the last applied cursor to
// the current device authentication generation in the caller's read snapshot.
// Receipt times alone cannot make old or unattributed progress current.
func ReadMigrationProgress(ctx context.Context, tx pgx.Tx, id uuid.UUID) ([]MigrationProgressFact, error) {
	target, err := validationtarget.Read(ctx, mdmdb.New(tx), id)
	if err != nil {
		return nil, err
	}
	rows, err := tx.Query(ctx, `SELECT f.path,f.value,f.observed_at,
 COALESCE(d.authentication_generation IS NOT NULL AND r.authentication_generation=d.authentication_generation
 AND i.authentication_generation=d.authentication_generation AND applied.authentication_generation=d.authentication_generation
 AND e.enabled AND NOT e.checked_out,false)
 FROM mdm_declaration_status_facts f
 JOIN mdm_enrolments e ON e.id=f.enrolment_id
 JOIN mdm_devices d ON d.device_channel_id=e.device_channel_id
 LEFT JOIN mdm_declaration_status_reports r ON r.id=f.report_id AND r.enrolment_id=e.id
 AND `+statusfacts.CurrentGenerationFactPredicate("f")+`
 LEFT JOIN mdm_declaration_status_ingest i ON i.enrolment_id=e.id
 LEFT JOIN mdm_declaration_status_reports applied ON applied.id=i.last_applied_report_id AND applied.enrolment_id=e.id
 WHERE e.id=$1 AND f.path IN ('migration-assistant.state','migration-assistant.report') ORDER BY f.path`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	facts := []MigrationProgressFact{}
	for rows.Next() {
		var f MigrationProgressFact
		var raw []byte
		var current bool
		if err := rows.Scan(&f.Path, &raw, &f.ObservedAt, &current); err != nil {
			return nil, err
		}
		f.Value = projectMigrationProgress(f.Path, raw, current)
		// Unsolicited raw items are not proof that this OS/channel/enrollment is
		// eligible. Use the same persisted target and generated gate as subscription.
		if current && schema.Validate(schema.FamilyStatusItem, f.Path, target) != nil {
			f.Value = MigrationProgress{Status: "unknown"}
		}
		f.ObservedAt = f.ObservedAt.UTC()
		facts = append(facts, f)
	}
	return facts, rows.Err()
}

func projectMigrationProgress(path string, raw []byte, current bool) MigrationProgress {
	invalid := MigrationProgress{Status: "invalid"}
	if !current {
		return MigrationProgress{Status: "stale"}
	}
	if len(raw) > maxFactValueBytes || string(raw) == "null" {
		return invalid
	}
	if path == MigrationStatePath {
		var state string
		if json.Unmarshal(raw, &state) != nil {
			return invalid
		}
		// Exact rangelist from the pinned Apple migration-assistant.state schema.
		// Its prose says "none" but rangelist says "waiting"; never invent an alias
		// or a meaning for waiting. Unknown extensions are not echoed to the UI.
		switch state {
		case "waiting", "migrating", "completed", "failed", "cancelled", "unknown":
			return MigrationProgress{Status: "observed", State: &state}
		}
		return MigrationProgress{Status: "unknown"}
	}
	if path != MigrationReportPath {
		return invalid
	}
	var object map[string]json.RawMessage
	if json.Unmarshal(raw, &object) != nil || object == nil {
		return invalid
	}
	result := MigrationProgress{Status: "observed"}
	for _, field := range []struct {
		key    string
		target **string
	}{
		{"completed-data-size", &result.CompletedDataSize}, {"total-data-size", &result.TotalDataSize},
		{"completed-file-count", &result.CompletedFileCount}, {"total-file-count", &result.TotalFileCount},
	} {
		value, ok := object[field.key]
		if !ok {
			continue
		}
		var n int64
		if string(value) == "null" || json.Unmarshal(value, &n) != nil || n < 0 {
			return invalid
		}
		text := strconv.FormatInt(n, 10)
		*field.target = &text
	}
	for _, field := range []struct {
		key    string
		target **time.Time
	}{{"start-time", &result.StartTime}, {"completion-time", &result.CompletionTime}} {
		raw, ok := object[field.key]
		if !ok {
			continue
		}
		var text string
		if json.Unmarshal(raw, &text) != nil {
			return invalid
		}
		parsed, err := time.Parse(time.RFC3339Nano, text)
		if err != nil {
			return invalid
		}
		parsed = parsed.UTC()
		*field.target = &parsed
	}
	if raw, ok := object["errors"]; ok {
		var errors []string
		if json.Unmarshal(raw, &errors) != nil || errors == nil || len(errors) > maxArrayItems {
			return invalid
		}
		count := len(errors)
		result.ErrorCount = &count
	}
	// Validate sensitive known members without retaining them. Extra extension
	// members are ignored, never represented as report fields or raw diagnostics.
	for _, key := range []string{"source-user", "target-user"} {
		if raw, ok := object[key]; ok {
			var text *string
			if json.Unmarshal(raw, &text) != nil || text == nil {
				return invalid
			}
		}
	}
	return result
}

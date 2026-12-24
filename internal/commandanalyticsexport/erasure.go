package commandanalyticsexport

import (
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"slices"
	"strconv"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// EraseDeviceContent removes retained command data, not the historical bulk
// read. Export takes a write lock through its expiry sweep before reading any
// windows. Refuse a concurrent publisher rather than miss its pending bytes.
func EraseDeviceContent(ctx context.Context, tx pgx.Tx, target uuid.UUID) error {
	if _, err := tx.Exec(ctx, `LOCK TABLE command_analytics_export_artifacts IN SHARE ROW EXCLUSIVE MODE NOWAIT`); err != nil {
		return err
	}
	rows, err := tx.Query(ctx, `SELECT id FROM command_analytics_export_artifacts
		WHERE applied_scope->'deviceIds' ? $1 OR position(convert_to($1::text,'UTF8') IN content)>0`, target.String())
	if err != nil {
		return err
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
	if err != nil {
		return err
	}
	for _, id := range ids {
		if err := eraseArtifact(ctx, tx, id, target.String()); err != nil {
			return err
		}
	}
	return nil
}

func eraseArtifact(ctx context.Context, tx pgx.Tx, id uuid.UUID, target string) error {
	var format Format
	var content, scopeJSON, digest, receipt []byte
	var actor uuid.UUID
	var maximum, count int
	var truncated, sourceTruncated bool
	var created, expires time.Time
	if err := tx.QueryRow(ctx, `SELECT a.format,a.content,a.applied_scope,a.evidence_digest,to_jsonb(r),a.requested_by_user_id,
		a.maximum_rows,a.row_count,a.truncated,a.source_truncated,a.created_at,a.expires_at
		FROM command_analytics_export_artifacts a JOIN command_analytics_export_bulk_reads r ON r.artifact_id=a.id WHERE a.id=$1`, id).Scan(&format, &content, &scopeJSON, &digest, &receipt, &actor, &maximum, &count, &truncated, &sourceTruncated, &created, &expires); err != nil {
		return err
	}
	var scope Scope
	if json.Unmarshal(scopeJSON, &scope) != nil || !scope.valid() || !slices.Contains(scope.DeviceIDs, target) {
		return ErrUnavailable
	}
	// The content carries nanoseconds that PostgreSQL timestamps do not. Check
	// the complete original representation before removing any shared rows.
	var document envelope
	if format == JSON {
		if json.Unmarshal(content, &document) != nil {
			return ErrUnavailable
		}
	} else if err := decodeCSV(content, &document); err != nil {
		return err
	}
	original, hash, err := materialize(document.Rows, scope, format, maximum, truncated, sourceTruncated, document.CreatedAt, document.ExpiresAt)
	if err != nil || len(document.Rows) != count || !bytes.Equal(original.Content, content) || !bytes.Equal(hash[:], digest) {
		return ErrUnavailable
	}
	kept := make([]Row, 0, count)
	sourceTruncated = false
	for _, row := range document.Rows {
		if !slices.Contains(scope.DeviceIDs, row.DeviceID) {
			return ErrUnavailable
		}
		if row.DeviceID != target {
			kept = append(kept, row)
			sourceTruncated = sourceTruncated || row.Truncated
		}
	}
	scope.DeviceIDs = slices.DeleteFunc(scope.DeviceIDs, func(id string) bool { return id == target })
	scopeJSON, err = json.Marshal(scope)
	if err != nil {
		return err
	}
	next, nextDigest, err := materialize(kept, scope, format, maximum, truncated, sourceTruncated, document.CreatedAt, document.ExpiresAt)
	if err != nil {
		return err
	}
	if len(scope.DeviceIDs) == 0 {
		next.Content = []byte{}
	}
	// The app has DELETE and INSERT, not UPDATE. The FK cascades on delete,
	// so restore the exact original receipt (including its original digest).
	// Only retained content changes; this is not a new download or audit event.
	if _, err := tx.Exec(ctx, `DELETE FROM command_analytics_export_artifacts WHERE id=$1`, id); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO command_analytics_export_artifacts
		(id,requested_by_user_id,format,applied_scope,maximum_rows,row_count,truncated,source_truncated,evidence_digest,content,created_at,expires_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)`, id, actor, format, scopeJSON, maximum, len(kept), truncated, sourceTruncated, nextDigest[:], next.Content, created, expires); err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `INSERT INTO command_analytics_export_bulk_reads SELECT * FROM jsonb_populate_record(NULL::command_analytics_export_bulk_reads,$1::jsonb)`, receipt)
	return err
}

// decodeCSV reads only the values not available from the artifact row. The
// caller verifies all headers, metadata and rows by round-tripping the file.
func decodeCSV(content []byte, document *envelope) error {
	reader := csv.NewReader(bytes.NewReader(content))
	reader.FieldsPerRecord = -1
	records, err := reader.ReadAll()
	if err != nil || len(records) < 10 || len(records[6]) != 2 || len(records[7]) != 2 {
		return ErrUnavailable
	}
	if document.CreatedAt, err = time.Parse(time.RFC3339Nano, records[6][1]); err != nil {
		return err
	}
	if document.ExpiresAt, err = time.Parse(time.RFC3339Nano, records[7][1]); err != nil {
		return err
	}
	document.Rows = make([]Row, 0, len(records)-10)
	for _, fields := range records[10:] {
		if len(fields) != 8 {
			return ErrUnavailable
		}
		row := Row{DeviceID: fields[0]}
		if row.WindowStartedAt, err = time.Parse(time.RFC3339Nano, fields[1]); err != nil {
			return err
		}
		if row.WindowEndedAt, err = time.Parse(time.RFC3339Nano, fields[2]); err != nil {
			return err
		}
		if row.Truncated, err = strconv.ParseBool(fields[3]); err != nil {
			return err
		}
		if fields[6] != "null" {
			count, err := strconv.ParseInt(fields[6], 10, 64)
			if err != nil {
				return err
			}
			last, err := time.Parse(time.RFC3339Nano, fields[7])
			if err != nil {
				return err
			}
			row.Subcommand, row.ArgumentShape, row.InvocationCount, row.LastRunAt = &fields[4], &fields[5], &count, &last
		}
		document.Rows = append(document.Rows, row)
	}
	return nil
}

// Package export materializes reproducible fleet-inventory downloads.
package export

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/csv"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"slices"
	"strconv"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/devicescope"
	"github.com/m7kni/brewmdm-control-plane/internal/export/retained"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/statusfacts"
	"github.com/m7kni/brewmdm-control-plane/internal/openfindings"
	"github.com/m7kni/brewmdm-control-plane/internal/posture"
)

var (
	ErrInvalidInput = errors.New("export input is invalid")
	ErrUnavailable  = errors.New("export storage is unavailable")
	ErrNotFound     = errors.New("export is not available")
	ErrTooLarge     = errors.New("export is larger than the artifact limit")
)

const (
	retention            = 7 * 24 * time.Hour
	deviceExportPageSize = 128
	// exportCursorRows is how many rows of a model are read at a time.
	exportCursorRows = 1000
)

type Model string

const (
	Devices               Model = "devices"
	InstalledPackages     Model = "installed-packages"
	PackageRollups        Model = "package-rollups"
	Licences              Model = "licences"
	OperationsOutcomes    Model = "operations-outcomes"
	PolicyRevisions       Model = "policy-revisions"
	VulnerabilityFindings Model = "vulnerability-findings"
)

// Job describes a completed immutable export. SourceAt is assigned by the
// database inside the materialization transaction; every exported row carries
// the observation ID from which its facts were read.
type Job struct {
	ID        string    `json:"id"`
	Model     Model     `json:"model"`
	SourceAt  time.Time `json:"sourceAt"`
	RowCount  int64     `json:"rowCount"`
	CreatedAt time.Time `json:"createdAt"`
	ExpiresAt time.Time `json:"expiresAt"`
}

type HistoryState string

const (
	Available HistoryState = "available"
	Expired   HistoryState = "expired"
)

type HistoryItem struct {
	ID              string       `json:"id"`
	RequesterUserID string       `json:"requestedByUserId"`
	Model           Model        `json:"model"`
	RowCount        int64        `json:"rowCount"`
	State           HistoryState `json:"state"`
	CreatedAt       time.Time    `json:"createdAt"`
	ExpiresAt       time.Time    `json:"expiresAt"`
}

type Artifact struct {
	Job         Job
	Format      string
	ContentType string
	// Size is the number of bytes that WriteTo writes.
	Size int64
	// WriteTo writes the stored artifact a part at a time. It stops with an
	// error if the parts are no longer there, because a device that the export
	// names was erased or the export expired.
	WriteTo func(context.Context, io.Writer) error
}

type Service struct {
	pool   *pgxpool.Pool
	audit  audit.Appender
	limits adminapi.ExportLimits
}

// Option changes how a Service is built.
type Option func(*Service)

// WithLimits replaces the shipped export limits.
func WithLimits(limits adminapi.ExportLimits) Option {
	return func(service *Service) { service.limits = limits }
}

func NewService(pool *pgxpool.Pool, options ...Option) (*Service, error) {
	if pool == nil {
		return nil, ErrInvalidInput
	}
	limits, err := adminapi.ExportLimitsV1()
	if err != nil {
		return nil, err
	}
	service := &Service{pool: pool, audit: audit.NewPostgresAppender(), limits: limits}
	for _, option := range options {
		option(service)
	}
	if service.limits.PartBytes <= 0 || service.limits.ArtifactBytes <= 0 {
		return nil, ErrInvalidInput
	}
	return service, nil
}

// Create snapshots current active-device package facts into JSON and CSV in
// one repeatable-read transaction. It commits before any HTTP download begins.
func (service *Service) Create(ctx context.Context, actorID, idempotencyKey string, model Model) (Job, error) {
	if service == nil || service.pool == nil || service.audit == nil || ctx == nil || !validUUID(actorID) || idempotencyKey == "" || len(idempotencyKey) > 512 || !validModel(model) {
		return Job{}, ErrInvalidInput
	}
	domain := "brewmdm.materialized-export.idempotency/v1\x00"
	if model == CompliancePostureDevices {
		domain = "brewmdm.compliance-posture-devices.idempotency/v1\x00"
	}
	digest := sha256.Sum256([]byte(domain + actorID + "\x00" + idempotencyKey))
	var job Job
	err := withTx(ctx, service.pool, func(tx pgx.Tx) error {
		// Take the publication lock before the first repeatable-read snapshot.
		// Otherwise an export could commit pre-erasure rows after their purge.
		if _, err := tx.Exec(ctx, `LOCK TABLE materialized_export_artifacts IN ROW EXCLUSIVE MODE`); err != nil {
			return err
		}
		scope, err := resolveExportModelScope(ctx, tx, actorID, model, true)
		if err != nil {
			return err
		}
		var id, createdBy uuid.UUID
		err = tx.QueryRow(ctx, `SELECT id, created_by_user_id, model, source_at, row_count, created_at, expires_at
			FROM materialized_export_jobs WHERE created_by_user_id = $1::uuid AND idempotency_digest = $2`, actorID, digest[:]).Scan(&id, &createdBy, &job.Model, &job.SourceAt, &job.RowCount, &job.CreatedAt, &job.ExpiresAt)
		if err == nil {
			if job.Model != model {
				return ErrInvalidInput
			}
			admitted, err := exportJobAdmitted(ctx, tx, id, createdBy, job.Model, job.RowCount, scope)
			if err != nil {
				return err
			}
			if !admitted {
				return auth.ErrSessionUnavailable
			}
			job.ID = id.String()
			return auth.RecordAgentResource(ctx, tx, job.ID)
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		var sourceAt time.Time
		if err := tx.QueryRow(ctx, "SELECT clock_timestamp()").Scan(&sourceAt); err != nil {
			return err
		}
		id = uuid.New()
		job = Job{ID: id.String(), Model: model, SourceAt: sourceAt.UTC(), CreatedAt: sourceAt.UTC(), ExpiresAt: sourceAt.UTC().Add(retention)}
		if _, err := tx.Exec(ctx, `INSERT INTO materialized_export_jobs
			(id, created_by_user_id, idempotency_digest, model, source_at, row_count, created_at, expires_at)
			VALUES ($1, $2::uuid, $3, $4, $5, 0, $6, $7)`, id, actorID, digest[:], model, job.SourceAt, job.CreatedAt, job.ExpiresAt); err != nil {
			return err
		}
		if job.RowCount, err = service.materializeScoped(ctx, tx, id, job.SourceAt, model, scope); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE materialized_export_jobs SET row_count = $2 WHERE id = $1`, id, job.RowCount); err != nil {
			return err
		}
		if _, err = tx.Exec(ctx, `INSERT INTO materialized_export_audit_events (export_id, actor_user_id, model, filter_json, row_count, occurred_at) VALUES ($1, $2::uuid, $3, '{}'::jsonb, $4, $5)`, id, actorID, model, job.RowCount, job.CreatedAt); err != nil {
			return err
		}
		entry, err := audit.NewExportMaterialized(actorID, id.String(), job.CreatedAt)
		if model == CompliancePostureDevices {
			entry, err = audit.NewComplianceExportActivity(actorID, id.String(), audit.ExportMaterialized, job.RowCount, job.CreatedAt)
		}
		if err != nil {
			return err
		}
		return service.audit.Append(ctx, tx, entry)
	})
	if err != nil {
		if errors.Is(err, auth.ErrSessionUnavailable) {
			return Job{}, err
		}
		if errors.Is(err, ErrInvalidInput) {
			return Job{}, ErrInvalidInput
		}
		if errors.Is(err, ErrTooLarge) {
			return Job{}, ErrTooLarge
		}
		return Job{}, ErrUnavailable
	}
	return job, nil
}

func (service *Service) Describe(ctx context.Context, id string) (Job, error) {
	if service == nil || service.pool == nil || ctx == nil || !validUUID(id) {
		return Job{}, ErrInvalidInput
	}
	actor, delegated := auth.AdmittedAgent(ctx)
	var job Job
	err := withTx(ctx, service.pool, func(tx pgx.Tx) error {
		if delegated {
			if err := auth.RequireAgentGrant(ctx, tx, actor, authz.FleetRead, false); err != nil {
				return err
			}
		}
		var exportID, createdBy uuid.UUID
		var err error
		job, exportID, createdBy, err = describeJob(ctx, tx, id)
		if err != nil {
			return err
		}
		scope, err := resolveExportModelScope(ctx, tx, "", job.Model, false)
		if err != nil {
			if errors.Is(err, auth.ErrSessionUnavailable) && job.Model == CompliancePostureDevices {
				return ErrNotFound
			}
			return err
		}
		admitted, err := exportJobAdmitted(ctx, tx, exportID, createdBy, job.Model, job.RowCount, scope)
		if err != nil {
			return err
		}
		if !admitted {
			return auth.ErrSessionUnavailable
		}
		return nil
	})
	if err != nil {
		return Job{}, err
	}
	return job, nil
}

type jobReader interface {
	Query(context.Context, string, ...any) (pgx.Rows, error)
	QueryRow(context.Context, string, ...any) pgx.Row
}

func describeJob(ctx context.Context, reader jobReader, id string) (Job, uuid.UUID, uuid.UUID, error) {
	var job Job
	var exportID, createdBy uuid.UUID
	err := reader.QueryRow(ctx, `SELECT id, created_by_user_id, model, source_at, row_count, created_at, expires_at
		FROM materialized_export_jobs WHERE id = $1::uuid AND expires_at > clock_timestamp()`, id).Scan(&exportID, &createdBy, &job.Model, &job.SourceAt, &job.RowCount, &job.CreatedAt, &job.ExpiresAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return Job{}, uuid.Nil, uuid.Nil, ErrNotFound
	}
	if err != nil || !validModel(job.Model) {
		return Job{}, uuid.Nil, uuid.Nil, ErrUnavailable
	}
	job.ID = exportID.String()
	return job, exportID, createdBy, nil
}

func (service *Service) List(ctx context.Context) ([]HistoryItem, error) {
	if service == nil || service.pool == nil || ctx == nil {
		return nil, ErrInvalidInput
	}
	_, delegated := auth.AdmittedAgent(ctx)
	var items []HistoryItem
	err := withTx(ctx, service.pool, func(tx pgx.Tx) error {
		principal, hasSession, err := resolveExportPrincipal(ctx, tx, "", auth.LockNone)
		if err != nil && (delegated || !errors.Is(err, auth.ErrSessionUnavailable)) {
			return err
		}
		visible := false
		if hasSession && err == nil {
			if _, compErr := scopeForPrincipalModel(ctx, tx, principal, CompliancePostureDevices); compErr == nil {
				visible = true
			} else if !errors.Is(compErr, auth.ErrSessionUnavailable) {
				return compErr
			}
		}
		all, listErr := listJobs(ctx, tx, visible)
		if listErr != nil {
			return listErr
		}
		if !hasSession || err != nil {
			if devicescope.Narrowed(ctx) {
				return auth.ErrSessionUnavailable
			}
			items = all
			return nil
		}
		// Preserve legacy direct-service calls (not narrowed by the HTTP route
		// boundary) when fleet.read is absent: compliance jobs are already
		// hidden above while HTTP callers enforce fleet.read before List.
		if !devicescope.Narrowed(ctx) {
			if _, fleetErr := auth.QualifyForList(ctx, tx, auth.Actor{Principal: principal}, auth.OperationFor("export.list", authz.FleetRead)); errors.Is(fleetErr, auth.ErrSessionUnavailable) {
				items = all
				return nil
			} else if fleetErr != nil {
				return fleetErr
			}
		}
		type modelAccess struct {
			allowed bool
			scope   exportScope
		}
		checked := make(map[Model]modelAccess)
		filtered := make([]HistoryItem, 0, len(all))
		for _, item := range all {
			access, ok := checked[item.Model]
			if !ok {
				scope, scopeErr := scopeForPrincipalModel(ctx, tx, principal, item.Model)
				if scopeErr != nil {
					if errors.Is(scopeErr, auth.ErrSessionUnavailable) {
						access = modelAccess{allowed: false}
					} else {
						return scopeErr
					}
				} else {
					access = modelAccess{allowed: true, scope: scope}
				}
				checked[item.Model] = access
			}
			if !access.allowed {
				continue
			}
			if access.scope.restricted {
				exportID, err := uuid.Parse(item.ID)
				if err != nil {
					return ErrUnavailable
				}
				createdBy, err := uuid.Parse(item.RequesterUserID)
				if err != nil {
					return ErrUnavailable
				}
				admitted, err := exportJobAdmitted(ctx, tx, exportID, createdBy, item.Model, item.RowCount, access.scope)
				if err != nil {
					return err
				}
				if !admitted {
					continue
				}
			}
			filtered = append(filtered, item)
		}
		items = filtered
		return nil
	})
	if err != nil {
		return nil, err
	}
	return items, nil
}

func listJobs(ctx context.Context, reader jobReader, complianceVisible bool) ([]HistoryItem, error) {
	rows, err := reader.Query(ctx, `SELECT id::text, created_by_user_id::text, model, row_count,
		CASE WHEN expires_at > clock_timestamp() THEN 'available' ELSE 'expired' END, created_at, expires_at
		FROM materialized_export_jobs WHERE ($1::boolean OR model <> $2)
		ORDER BY created_at DESC, id DESC LIMIT 100`, complianceVisible, CompliancePostureDevices)
	if err != nil {
		return nil, ErrUnavailable
	}
	defer rows.Close()
	items := make([]HistoryItem, 0)
	for rows.Next() {
		var item HistoryItem
		if err := rows.Scan(&item.ID, &item.RequesterUserID, &item.Model, &item.RowCount, &item.State, &item.CreatedAt, &item.ExpiresAt); err != nil || !validModel(item.Model) || (item.State != Available && item.State != Expired) {
			return nil, ErrUnavailable
		}
		items = append(items, item)
	}
	if rows.Err() != nil {
		return nil, ErrUnavailable
	}
	return items, nil
}

func (service *Service) Open(ctx context.Context, actorID, id, format string) (Artifact, error) {
	if service == nil || service.pool == nil || service.audit == nil || ctx == nil || !validUUID(actorID) || !validUUID(id) || (format != "json" && format != "csv") {
		return Artifact{}, ErrInvalidInput
	}
	var artifact Artifact
	var exportID uuid.UUID
	var parts int
	var retryAuthority bool
	open := func(tx pgx.Tx) error {
		retryAuthority = false
		var createdBy uuid.UUID
		if err := tx.QueryRow(ctx, `SELECT id, created_by_user_id, model, source_at, row_count, created_at, expires_at
			FROM materialized_export_jobs WHERE id = $1::uuid AND expires_at > clock_timestamp()`, id).Scan(
			&exportID, &createdBy, &artifact.Job.Model, &artifact.Job.SourceAt, &artifact.Job.RowCount, &artifact.Job.CreatedAt, &artifact.Job.ExpiresAt); err != nil {
			return err
		}
		scope, err := resolveExportModelScope(ctx, tx, actorID, artifact.Job.Model, true)
		if err != nil {
			var pgErr *pgconn.PgError
			retryAuthority = ctx.Value(scopedDownloadKey{}) == id && errors.As(err, &pgErr) && pgErr.Code == "40001"
			if errors.Is(err, auth.ErrSessionUnavailable) && artifact.Job.Model == CompliancePostureDevices {
				return ErrNotFound
			}
			return err
		}
		admitted, err := exportJobAdmitted(ctx, tx, exportID, createdBy, artifact.Job.Model, artifact.Job.RowCount, scope)
		if err != nil {
			return err
		}
		if !admitted {
			return auth.ErrSessionUnavailable
		}
		// Check every part here, before any of the file is sent.
		var last int
		var intact bool
		if err := tx.QueryRow(ctx, `SELECT count(*), coalesce(max(part), -1), coalesce(sum(length(content)), 0)::bigint,
			coalesce(bool_and(content_digest = sha256(content)), false)
			FROM materialized_export_artifacts WHERE export_id = $1 AND format = $2`, exportID, format).Scan(&parts, &last, &artifact.Size, &intact); err != nil {
			return err
		}
		if parts == 0 {
			return ErrNotFound
		}
		if !intact || last != parts-1 {
			return ErrUnavailable
		}
		if err := requireNoErasedExportDevices(ctx, tx, exportID); err != nil {
			return err
		}
		artifact.Job.ID, artifact.Format = exportID.String(), format
		entry, err := audit.NewExportDownloaded(actorID, artifact.Job.ID)
		if artifact.Job.Model == CompliancePostureDevices {
			entry, err = audit.NewComplianceExportActivity(actorID, artifact.Job.ID, audit.ExportDownloaded, artifact.Job.RowCount, time.Time{})
		}
		if err != nil {
			return err
		}
		return service.audit.Append(ctx, tx, entry)
	}
	err := withTx(ctx, service.pool, open)
	if retryAuthority {
		// The first transaction has rolled back without opening the artifact.
		// Resolve both capabilities again in a fresh database snapshot.
		err = withTx(ctx, service.pool, open)
	}
	if errors.Is(err, auth.ErrSessionUnavailable) {
		return Artifact{}, err
	}
	if errors.Is(err, pgx.ErrNoRows) || errors.Is(err, ErrNotFound) {
		return Artifact{}, ErrNotFound
	}
	if err != nil {
		return Artifact{}, ErrUnavailable
	}
	if format == "csv" {
		artifact.ContentType = "text/csv"
	} else {
		artifact.ContentType = "application/json"
	}
	artifact.WriteTo = func(ctx context.Context, w io.Writer) error {
		// Each part is read on its own, so a slow download holds no transaction
		// and an erasure that commits during it stops the rest.
		for part := range parts {
			var content []byte
			if err := service.pool.QueryRow(ctx, `SELECT content FROM materialized_export_artifacts
				WHERE export_id = $1 AND format = $2 AND part = $3`, exportID, format, part).Scan(&content); err != nil {
				return ErrUnavailable
			}
			if _, err := w.Write(content); err != nil {
				return err
			}
		}
		return nil
	}
	return artifact, nil
}

// An export that names an erased device is never served. Erasure removes its
// content; this refuses one that still has it. The device.erased event commits
// with erasure and is retained longer than the export.
func requireNoErasedExportDevices(ctx context.Context, tx pgx.Tx, exportID uuid.UUID) error {
	var erased bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM materialized_export_devices device
		JOIN audit_events erasure ON erasure.subject_id = device.device_id AND erasure.event_type = 'device.erased'
		WHERE device.export_id = $1)`, exportID).Scan(&erased); err != nil {
		return err
	}
	if erased {
		return ErrNotFound
	}
	return nil
}

// artifactParts stores one format of an export as it is written, holding at
// most one part.
type artifactParts struct {
	ctx    context.Context
	tx     pgx.Tx
	export uuid.UUID
	format string
	limits adminapi.ExportLimits
	buffer bytes.Buffer
	size   int64
	next   int
}

func (parts *artifactParts) Write(value []byte) (int, error) {
	if int64(len(value)) > parts.limits.ArtifactBytes-parts.size {
		return 0, ErrTooLarge
	}
	parts.size += int64(len(value))
	parts.buffer.Write(value)
	if parts.buffer.Len() >= parts.limits.PartBytes {
		if err := parts.flush(); err != nil {
			return 0, err
		}
	}
	return len(value), nil
}

func (parts *artifactParts) flush() error {
	if parts.buffer.Len() == 0 {
		return nil
	}
	content := parts.buffer.Bytes()
	digest := sha256.Sum256(content)
	if _, err := parts.tx.Exec(parts.ctx, `INSERT INTO materialized_export_artifacts (export_id, format, part, content_digest, content)
		VALUES ($1, $2, $3, $4, $5)`, parts.export, parts.format, parts.next, digest[:], content); err != nil {
		return err
	}
	parts.next++
	parts.buffer.Reset()
	return nil
}

// exportDevices collects the devices that the rows name and stores them.
type exportDevices struct {
	export  uuid.UUID
	member  string
	pending map[uuid.UUID]bool
}

func (devices *exportDevices) add(ctx context.Context, tx pgx.Tx, model Model, row map[string]any) error {
	if devices.member == "" {
		return nil
	}
	value, exists := row[devices.member]
	// An MDM-only compliance row has no agent device; track its enrolment ID so
	// download scope rechecks cover MDM-only rows too.
	if exists && value == nil && model == CompliancePostureDevices {
		enrolmentText, _ := row["enrolmentId"].(string)
		if enrolmentText == "" {
			return ErrUnavailable
		}
		id, err := uuid.Parse(enrolmentText)
		if err != nil {
			return ErrUnavailable
		}
		devices.pending[id] = true
		if len(devices.pending) < exportCursorRows {
			return nil
		}
		return devices.flush(ctx, tx)
	}
	text, _ := value.(string)
	id, err := uuid.Parse(text)
	if err != nil {
		return ErrUnavailable
	}
	devices.pending[id] = true
	if len(devices.pending) < exportCursorRows {
		return nil
	}
	return devices.flush(ctx, tx)
}

func (devices *exportDevices) flush(ctx context.Context, tx pgx.Tx) error {
	if len(devices.pending) == 0 {
		return nil
	}
	_, err := tx.Exec(ctx, `INSERT INTO materialized_export_devices (export_id, device_id)
		SELECT $1, unnest($2::uuid[]) ON CONFLICT DO NOTHING`, devices.export, slices.Collect(maps.Keys(devices.pending)))
	clear(devices.pending)
	return err
}

// materialize writes both formats of an export into the job's parts and records
// the devices they name. It returns the number of rows.
func (service *Service) materialize(ctx context.Context, tx pgx.Tx, id uuid.UUID, sourceAt time.Time, model Model) (int64, error) {
	return service.materializeScoped(ctx, tx, id, sourceAt, model, exportScope{})
}

func (service *Service) materializeScoped(ctx context.Context, tx pgx.Tx, id uuid.UUID, sourceAt time.Time, model Model, scope exportScope) (int64, error) {
	query, ok := modelQueries[model]
	if !ok && model != CompliancePostureDevices {
		return 0, ErrInvalidInput
	}
	jsonArtifact := &artifactParts{ctx: ctx, tx: tx, export: id, format: "json", limits: service.limits}
	version := "brewmdm.materialized-export/v1"
	if model == Devices {
		version = "brewmdm.materialized-export/v2"
	}
	header, err := json.Marshal(struct {
		SchemaVersion string    `json:"schemaVersion"`
		Model         Model     `json:"model"`
		SourceAt      time.Time `json:"sourceAt"`
	}{SchemaVersion: version, Model: model, SourceAt: sourceAt})
	if err != nil || len(header) == 0 || header[len(header)-1] != '}' {
		return 0, ErrUnavailable
	}
	if _, err := jsonArtifact.Write(header[:len(header)-1]); err != nil {
		return 0, err
	}
	if _, err := io.WriteString(jsonArtifact, `,"rows":[`); err != nil {
		return 0, err
	}

	csvArtifact := &artifactParts{ctx: ctx, tx: tx, export: id, format: "csv", limits: service.limits}
	devices := &exportDevices{export: id, member: retained.DeviceMember(string(model)), pending: map[uuid.UUID]bool{}}
	csvWriter := csv.NewWriter(csvArtifact)
	columns := append([]string{"sourceAt"}, modelColumns[model]...)
	if err := csvWriter.Write(columns); err != nil {
		return 0, err
	}
	csvWriter.Flush()
	if err := csvWriter.Error(); err != nil {
		return 0, err
	}

	var health map[string]*homebrewHealth
	if model == Devices {
		if health, err = readHomebrewHealth(ctx, tx, scope); err != nil {
			return 0, err
		}
	}
	var rowCount int64
	writeRow := func(raw []byte, facts *statusfacts.EnrolmentFacts) error {
		var row map[string]any
		if err := json.Unmarshal(raw, &row); err != nil {
			return ErrUnavailable
		}
		if model == Devices {
			platform, _ := row["platform"].(string)
			applyDevicePlatformFacts(row, platform, facts)
			// A nil entry marshals as null: no posture verdict reads this endpoint.
			deviceID, _ := row["deviceId"].(string)
			row["homebrewHealth"] = health[deviceID]
			var err error
			raw, err = json.Marshal(row)
			if err != nil {
				return err
			}
		}
		if rowCount > 0 {
			if _, err := jsonArtifact.Write([]byte{','}); err != nil {
				return err
			}
		}
		if _, err := jsonArtifact.Write(raw); err != nil {
			return err
		}
		record := []string{sourceAt.Format(time.RFC3339Nano)}
		for _, column := range modelColumns[model] {
			value, exists := row[column]
			if !exists {
				return ErrUnavailable
			}
			encoded, err := json.Marshal(value)
			if err != nil {
				return err
			}
			// JSON scalar encoding makes CSV null and empty string distinct:
			// null is `null`, while an empty string is `""`.
			record = append(record, string(encoded))
		}
		if err := csvWriter.Write(record); err != nil {
			return err
		}
		csvWriter.Flush()
		if err := csvWriter.Error(); err != nil {
			return err
		}
		if err := devices.add(ctx, tx, model, row); err != nil {
			return err
		}
		rowCount++
		return nil
	}
	switch model {
	case Devices:
		if err := writeDeviceExportPages(ctx, tx, query, scope, writeRow); err != nil {
			return 0, err
		}
	case CompliancePostureDevices:
		if err := writeComplianceExport(ctx, tx, sourceAt, scope, func(raw []byte) error { return writeRow(raw, nil) }); err != nil {
			return 0, err
		}
	default:
		cursorQuery := scopedModelQuery(model, query, scope)
		if err := writeCursorRows(ctx, tx, cursorQuery, scope, writeRow); err != nil {
			return 0, err
		}
		if model == PackageRollups {
			if err := recordPackageRollupDevices(ctx, tx, id, scope); err != nil {
				return 0, err
			}
		}
	}
	if _, err := io.WriteString(jsonArtifact, `]}`); err != nil {
		return 0, err
	}
	for _, flush := range []func() error{jsonArtifact.flush, csvArtifact.flush, func() error { return devices.flush(ctx, tx) }} {
		if err := flush(); err != nil {
			return 0, err
		}
	}
	return rowCount, nil
}

// writeCursorRows reads a model through a cursor, so that no result is open
// while a part is stored. PostgreSQL DECLARE is a utility statement and does
// not accept $1/$2 bind parameters, so scoped cursors bind the caller's scope
// through transaction-local settings before declaring the cursor.
func writeCursorRows(ctx context.Context, tx pgx.Tx, query string, scope exportScope, writeRow func([]byte, *statusfacts.EnrolmentFacts) error) error {
	if scope.restricted {
		if _, err := tx.Exec(ctx, `SELECT set_config('brewmdm.export_scope_user', $1::uuid::text, true),
			set_config('brewmdm.export_scope_qualified', $2::uuid[]::text, true)`, scope.userID, scope.qualified); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(ctx, `DECLARE export_rows NO SCROLL CURSOR FOR `+query); err != nil {
		return err
	}
	for {
		rows, err := tx.Query(ctx, `FETCH FORWARD `+strconv.Itoa(exportCursorRows)+` FROM export_rows`)
		if err != nil {
			return err
		}
		page, err := pgx.CollectRows(rows, pgx.RowTo[[]byte])
		if err != nil {
			return err
		}
		for _, raw := range page {
			if err := writeRow(raw, nil); err != nil {
				return err
			}
		}
		if len(page) < exportCursorRows {
			_, err = tx.Exec(ctx, `CLOSE export_rows`)
			return err
		}
	}
}

func scopedModelQuery(model Model, base string, scope exportScope) string {
	if !scope.restricted {
		return base
	}
	const (
		userExpr      = "current_setting('brewmdm.export_scope_user')"
		qualifiedExpr = "current_setting('brewmdm.export_scope_qualified')"
	)
	switch model {
	case InstalledPackages:
		return scope.cte(userExpr, qualifiedExpr) + `SELECT jsonb_build_object('deviceId',endpoint.id::text,'deviceName',endpoint.name,'sourceObservationId',package.observation_id::text,'kind',package.kind,'tapKey',package.tap_key,'token',package.token,'firstObservedAt',package.first_observed_at,'facts',package.facts)
			FROM device_homebrew_inventory_current_packages package
			JOIN managed_endpoints endpoint ON endpoint.id=package.device_id
			WHERE endpoint.status='active' AND ` + scope.endpointPredicate("endpoint.id") + `
			ORDER BY endpoint.name,endpoint.id,package.kind,package.tap_key,package.token`
	case PackageRollups:
		return scope.cte(userExpr, qualifiedExpr) + `, scoped_packages AS (
			SELECT package.device_id, package.kind, package.tap_key, package.token, package.facts, observation.accepted_at,
				(
					package.kind = 'cask' OR EXISTS (
						SELECT 1
						FROM jsonb_array_elements(COALESCE(package.facts->'installed', '[]'::jsonb)) AS installed(version)
						WHERE (installed.version->>'installedOnRequest')::boolean
					)
				) AS is_explicit
			FROM device_homebrew_inventory_current_packages package
			JOIN managed_endpoints endpoint ON endpoint.id = package.device_id
			JOIN homebrew_inventory_observations observation
				ON observation.device_id = package.device_id AND observation.observation_id = package.observation_id
			WHERE endpoint.status = 'active' AND ` + scope.endpointPredicate("endpoint.id") + `
		)
		SELECT jsonb_build_object(
			'kind', kind,
			'tapKey', tap_key,
			'token', token,
			'devicesInstalled', count(DISTINCT device_id),
			'outdatedDevices', count(DISTINCT device_id) FILTER (WHERE COALESCE((facts->>'outdated')::boolean, false)),
			'installation', CASE WHEN bool_or(is_explicit) THEN 'explicit' ELSE 'transitive' END,
			'asOf', max(accepted_at)
		)
		FROM scoped_packages
		GROUP BY kind, tap_key, token
		ORDER BY kind, tap_key, token`
	case OperationsOutcomes:
		return scope.cte(userExpr, qualifiedExpr) + `SELECT jsonb_build_object('operationId',operation.id::text,'createdAt',operation.created_at,'expiresAt',operation.expires_at,'commandKind',operation.command_kind,'packageKind',operation.package_kind,'packageIdentity',operation.package_identity,'endpointId',target.endpoint_id::text,'state',target.state,'terminalAt',target.terminal_at,'terminalDisposition',target.terminal_disposition)
			FROM operations operation
			JOIN operation_targets target ON target.operation_id=operation.id
			WHERE ` + scope.endpointPredicate("target.endpoint_id") + `
			ORDER BY operation.created_at,operation.id,target.endpoint_id`
	case VulnerabilityFindings:
		return openfindings.Evidence + `, access_scope AS MATERIALIZED (
			SELECT fleet, group_id FROM public.access_rows(` + userExpr + `::uuid, ` + qualifiedExpr + `::uuid[], false, NULL::uuid[])
		), export_findings AS (
			SELECT device_id,observation_id,kind,tap_key,token,installed_version,advisory_id,severity,
			       affected_range,fixed_version,source,mapping_confidence,incomplete
			FROM open_findings
			WHERE ` + scope.endpointPredicate("device_id") + `
			UNION ALL
			SELECT f.device_id,f.observation_id,f.kind,f.tap_key,f.token,f.installed_version,f.advisory_id,f.severity,
			       f.affected_range,f.fixed_version,f.source,f.mapping_confidence,a.assessment_state <> 'findings'
			FROM advisory_findings f JOIN latest ON latest.id=f.refresh_id
			JOIN advisory_package_assessments a USING (refresh_id,device_id,observation_id,kind,tap_key,token,installed_version)
			WHERE f.kind='mdm-app' AND ` + scope.enrolmentIDPredicate("f.device_id") + `
		)
		SELECT jsonb_build_object('deviceId',device_id::text,'sourceObservationId',observation_id::text,
			'kind',kind,'tapKey',tap_key,'token',token,'installedVersion',installed_version,
			'advisoryId',advisory_id,'severity',severity,'affectedRange',affected_range,'fixedVersion',fixed_version,
			'source',source,'mappingConfidence',mapping_confidence,'assessmentIncomplete',incomplete)
		FROM export_findings ORDER BY severity DESC,advisory_id,device_id,kind,tap_key,token,installed_version`
	default:
		return base
	}
}

func recordPackageRollupDevices(ctx context.Context, tx pgx.Tx, exportID uuid.UUID, scope exportScope) error {
	if !scope.restricted {
		_, err := tx.Exec(ctx, `INSERT INTO materialized_export_devices (export_id, device_id)
			SELECT DISTINCT $1::uuid, package.device_id
			FROM device_homebrew_inventory_current_packages package
			JOIN managed_endpoints endpoint ON endpoint.id = package.device_id
			WHERE endpoint.status = 'active'
			ON CONFLICT DO NOTHING`, exportID)
		return err
	}
	_, err := tx.Exec(ctx, scope.cte("$2", "$3")+`INSERT INTO materialized_export_devices (export_id, device_id)
		SELECT DISTINCT $1::uuid, package.device_id
		FROM device_homebrew_inventory_current_packages package
		JOIN managed_endpoints endpoint ON endpoint.id = package.device_id
		WHERE endpoint.status = 'active' AND `+scope.endpointPredicate("endpoint.id")+`
		ON CONFLICT DO NOTHING`, exportID, scope.userID, scope.qualified)
	return err
}

// Fact states for the Devices model. A reader must be able to tell a fact that
// does not exist for the device's platform from one that exists and has not
// arrived: the first is not_applicable, the second not_collected.
const (
	factStateCollected     = "collected"
	factStateNotCollected  = "not_collected"
	factStateNotApplicable = "not_applicable"
)

// applyDevicePlatformFacts sets ddmFacts and the two state columns for one
// device row. The device-facts record and the typed MDM facts are macOS
// vocabularies: a Linux endpoint has neither an MDM channel nor a frozen
// device-facts shape, so both are not applicable there and any macOS-shaped
// reading is withheld rather than exported as though it described Linux.
func applyDevicePlatformFacts(row map[string]any, platform string, ddm *statusfacts.EnrolmentFacts) {
	if platform == "linux" {
		row["sourceObservationId"], row["factCollectedAt"], row["facts"], row["ddmFacts"] = nil, nil, nil, nil
		row["factsState"], row["ddmFactsState"] = factStateNotApplicable, factStateNotApplicable
		return
	}
	row["factsState"], row["ddmFactsState"] = factStateNotCollected, factStateNotCollected
	if row["facts"] != nil {
		row["factsState"] = factStateCollected
	}
	if ddm == nil {
		row["ddmFacts"] = nil
		return
	}
	// A correlated Mac with no projection for its current authentication
	// generation carries only the synthetic unreported document; that is not
	// collected, though the document is still exported as it always was.
	row["ddmFacts"] = ddm
	if ddm.Available {
		row["ddmFactsState"] = factStateCollected
	}
}

// homebrewHealth is the Homebrew health rules of the device posture verdict
// that reads an endpoint as its Mac's agent.
type homebrewHealth struct {
	PolicyVersion int                  `json:"policyVersion"`
	Rules         []homebrewHealthRule `json:"rules"`
}

type homebrewHealthRule struct {
	RuleID string            `json:"ruleId"`
	State  posture.RuleState `json:"state"`
	Reason posture.Reason    `json:"reason"`
}

// readHomebrewHealth evaluates the Homebrew rules in the export's own snapshot,
// keyed by agent endpoint. It reads none of the paged typed facts. An endpoint
// that is the agent of more than one posture device is left out: nothing says
// which of them it is.
func readHomebrewHealth(ctx context.Context, tx pgx.Tx, scope exportScope) (map[string]*homebrewHealth, error) {
	limits, err := adminapi.PostureLimitsV1()
	if err != nil {
		return nil, err
	}
	var devices []posture.HomebrewResult
	if scope.restricted {
		devices, err = posture.HomebrewResultsForScope(ctx, tx, limits, scope.userID, scope.qualified)
	} else {
		devices, err = posture.HomebrewResults(ctx, tx, limits)
	}
	if err != nil {
		return nil, err
	}
	result := map[string]*homebrewHealth{}
	var ambiguous []string
	for _, device := range devices {
		if device.AgentID == nil {
			continue
		}
		if _, seen := result[*device.AgentID]; seen {
			ambiguous = append(ambiguous, *device.AgentID)
			continue
		}
		health := &homebrewHealth{PolicyVersion: device.PolicyVersion, Rules: []homebrewHealthRule{}}
		for _, rule := range device.Rules {
			health.Rules = append(health.Rules, homebrewHealthRule{RuleID: rule.RuleID, State: rule.State, Reason: rule.Reason})
		}
		result[*device.AgentID] = health
	}
	for _, id := range ambiguous {
		delete(result, id)
	}
	return result, nil
}

type deviceExportKey struct {
	name string
	id   uuid.UUID
}

type deviceExportRow struct {
	key deviceExportKey
	raw []byte
}

func writeDeviceExportPages(ctx context.Context, tx pgx.Tx, query string, scope exportScope, writeRow func([]byte, *statusfacts.EnrolmentFacts) error) error {
	// A correlated endpoint is a Mac. Keep the same platform view and use the
	// same repeatable-read transaction for every endpoint and typed-fact read.
	macItems := declarative.StatusItemsForTarget(schema.Target{OS: "macOS", Platform: "macos"})
	var after *deviceExportKey
	for {
		page, err := readDeviceExportPage(ctx, tx, query, after, scope)
		if err != nil || len(page) == 0 {
			return err
		}
		ids := make([]uuid.UUID, len(page))
		for i, row := range page {
			ids[i] = row.key.id
		}
		ddmFacts, err := statusfacts.ReadCorrelatedMany(ctx, tx, ids)
		if err != nil {
			return err
		}
		for _, row := range page {
			var projected *statusfacts.EnrolmentFacts
			if facts, exists := ddmFacts[row.key.id]; exists {
				facts.DeviceFacts, _ = statusfacts.PlatformView(facts.DeviceFacts, macItems)
				projected = &facts
			}
			if err := writeRow(row.raw, projected); err != nil {
				return err
			}
		}
		if len(page) < deviceExportPageSize {
			return nil
		}
		// Copy only the last key; no rows or facts carry over to the next page.
		last := page[len(page)-1].key
		after = &last
	}
}

func readDeviceExportPage(ctx context.Context, tx pgx.Tx, query string, after *deviceExportKey, scope exportScope) ([]deviceExportRow, error) {
	args := []any{deviceExportPageSize}
	if scope.restricted {
		query = scope.cte("$2", "$3") + query + ` WHERE ` + scope.endpointPredicate("endpoint.id")
		args = append(args, scope.userID, scope.qualified)
		if after != nil {
			query += ` AND (endpoint.name,endpoint.id) > ($4::text,$5::uuid)`
			args = append(args, after.name, after.id)
		}
	} else if after != nil {
		query += ` WHERE (endpoint.name,endpoint.id) > ($2::text,$3::uuid)`
		args = append(args, after.name, after.id)
	}
	rows, err := tx.Query(ctx, query+` ORDER BY endpoint.name,endpoint.id LIMIT $1`, args...)
	if err != nil {
		return nil, err
	}
	// CollectRows closes the page's result set before the facts query uses tx.
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (deviceExportRow, error) {
		var device deviceExportRow
		err := row.Scan(&device.key.name, &device.key.id, &device.raw)
		return device, err
	})
}

var modelQueries = map[Model]string{
	Devices: `SELECT endpoint.name,endpoint.id,jsonb_build_object('deviceId',endpoint.id::text,'name',endpoint.name,'placement',endpoint.placement,'authorityStatus',endpoint.status,'liveness',CASE WHEN endpoint.status <> 'active' THEN NULL WHEN endpoint.first_authoritative_activity_at IS NULL THEN 'never-seen' WHEN endpoint.last_seen_at < transaction_timestamp()-policy.stale_after THEN 'stale' ELSE 'current' END,'lastSeenAt',endpoint.last_seen_at,'variant',endpoint.endpoint_update_variant,'createdAt',endpoint.created_at,'revokedAt',endpoint.revoked_at,'platform',endpoint.platform,'sourceObservationId',fact.id::text,'factCollectedAt',fact.collected_at,'facts',fact.facts)
		FROM managed_endpoints endpoint CROSS JOIN endpoint_liveness_runtime_policy policy LEFT JOIN device_fact_heads fact_head ON fact_head.device_id=endpoint.id LEFT JOIN device_fact_observations fact ON fact.id=fact_head.observation_id`,
	InstalledPackages:  `SELECT jsonb_build_object('deviceId',endpoint.id::text,'deviceName',endpoint.name,'sourceObservationId',package.observation_id::text,'kind',package.kind,'tapKey',package.tap_key,'token',package.token,'firstObservedAt',package.first_observed_at,'facts',package.facts) FROM device_homebrew_inventory_current_packages package JOIN managed_endpoints endpoint ON endpoint.id=package.device_id WHERE endpoint.status='active' ORDER BY endpoint.name,endpoint.id,package.kind,package.tap_key,package.token`,
	PackageRollups:     `SELECT jsonb_build_object('kind',rollup.kind,'tapKey',rollup.tap_key,'token',rollup.token,'devicesInstalled',rollup.devices_installed,'outdatedDevices',rollup.outdated_devices,'installation',classification.installation,'asOf',rollup.as_of) FROM homebrew_inventory_package_rollups rollup JOIN homebrew_inventory_package_installation_rollups classification USING(kind,tap_key,token) ORDER BY rollup.kind,rollup.tap_key,rollup.token`,
	Licences:           `SELECT jsonb_build_object('license',license,'devices',count(DISTINCT device_id),'formulae',count(DISTINCT (tap_key,token))) FROM device_homebrew_inventory_current_packages WHERE kind='formula' GROUP BY license ORDER BY license IS NULL DESC,license`,
	OperationsOutcomes: `SELECT jsonb_build_object('operationId',operation.id::text,'createdAt',operation.created_at,'expiresAt',operation.expires_at,'commandKind',operation.command_kind,'packageKind',operation.package_kind,'packageIdentity',operation.package_identity,'endpointId',target.endpoint_id::text,'state',target.state,'terminalAt',target.terminal_at,'terminalDisposition',target.terminal_disposition) FROM operations operation JOIN operation_targets target ON target.operation_id=operation.id ORDER BY operation.created_at,operation.id,target.endpoint_id`,
	PolicyRevisions:    `SELECT jsonb_build_object('id',id::text,'revision',revision,'activatedAt',activated_at,'activatedByOwnerUserId',activated_by_owner_user_id::text,'formulae',convert_from(canonical_payload,'UTF8')::jsonb->'formulae','casks',convert_from(canonical_payload,'UTF8')::jsonb->'casks') FROM policy_baselines ORDER BY revision`,
	// App findings retain the existing latest-refresh scope. An app transition
	// can outlive its enrolment and must never restore an erased record.
	VulnerabilityFindings: openfindings.Evidence + `, export_findings AS (
		SELECT device_id,observation_id,kind,tap_key,token,installed_version,advisory_id,severity,
		       affected_range,fixed_version,source,mapping_confidence,incomplete
		FROM open_findings
		UNION ALL
		SELECT f.device_id,f.observation_id,f.kind,f.tap_key,f.token,f.installed_version,f.advisory_id,f.severity,
		       f.affected_range,f.fixed_version,f.source,f.mapping_confidence,a.assessment_state <> 'findings'
		FROM advisory_findings f JOIN latest ON latest.id=f.refresh_id
		JOIN advisory_package_assessments a USING (refresh_id,device_id,observation_id,kind,tap_key,token,installed_version)
		WHERE f.kind='mdm-app'
	)
	SELECT jsonb_build_object('deviceId',device_id::text,'sourceObservationId',observation_id::text,
		'kind',kind,'tapKey',tap_key,'token',token,'installedVersion',installed_version,
		'advisoryId',advisory_id,'severity',severity,'affectedRange',affected_range,'fixedVersion',fixed_version,
		'source',source,'mappingConfidence',mapping_confidence,'assessmentIncomplete',incomplete)
	FROM export_findings ORDER BY severity DESC,advisory_id,device_id,kind,tap_key,token,installed_version`,
}

var modelColumns = map[Model][]string{
	CompliancePostureDevices: {"enrolmentId", "deviceId", "platform", "policyId", "policyVersion", "checkPolicies", "state", "reason", "rules"},
	Devices:                  {"deviceId", "name", "placement", "authorityStatus", "liveness", "lastSeenAt", "variant", "createdAt", "revokedAt", "sourceObservationId", "factCollectedAt", "facts", "homebrewHealth", "ddmFacts", "platform", "factsState", "ddmFactsState"}, InstalledPackages: {"deviceId", "deviceName", "sourceObservationId", "kind", "tapKey", "token", "firstObservedAt", "facts"}, PackageRollups: {"kind", "tapKey", "token", "devicesInstalled", "outdatedDevices", "installation", "asOf"}, Licences: {"license", "devices", "formulae"}, OperationsOutcomes: {"operationId", "createdAt", "expiresAt", "commandKind", "packageKind", "packageIdentity", "endpointId", "state", "terminalAt", "terminalDisposition"}, PolicyRevisions: {"id", "revision", "activatedAt", "activatedByOwnerUserId", "formulae", "casks"}, VulnerabilityFindings: {"deviceId", "sourceObservationId", "kind", "tapKey", "token", "installedVersion", "advisoryId", "severity", "affectedRange", "fixedVersion", "source", "mappingConfidence", "assessmentIncomplete"},
}

func validModel(model Model) bool {
	_, ok := modelColumns[model]
	return ok
}

func withTx(ctx context.Context, pool *pgxpool.Pool, operation func(pgx.Tx) error) error {
	tx, err := pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead})
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := operation(tx); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func validUUID(value string) bool { return canonicalid.Valid(value) }

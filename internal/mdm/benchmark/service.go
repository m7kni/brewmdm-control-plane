package benchmark

import (
	"context"
	"errors"
	"math"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/posture"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

// Checks is the posture service a benchmark reuses: its verdicts, exception
// handling and check policies. The benchmark adds no verdict, exception or
// authority of its own.
type Checks interface {
	VisitFleet(context.Context, auth.Session, func(posture.Device) error) (time.Time, error)
	Device(context.Context, auth.Session, string) (posture.DeviceView, error)
	CreateCheckPolicyWith(context.Context, auth.Session, posture.CheckPolicyRequest, func(context.Context, pgx.Tx, posture.CheckPolicyCreation) error) (posture.CheckPolicyCreation, error)
}

// Service lists the shipped benchmark releases and the ledger of imports, and
// joins a revision to posture. Its errors are the posture service's.
type Service struct {
	pool            *pgxpool.Pool
	checks          Checks
	releases        []Release
	refused         []RefusedRelease
	timeout         time.Duration
	importPageItems int
}

// NewService takes the shipped releases and the refused ones (Published). There
// may be no release: imported revisions stay readable without one. A release
// that was not made by an import is an error; one over the stored size is
// refused like any other.
func NewService(pool *pgxpool.Pool, checks Checks, releases []Release, refused []RefusedRelease, limits adminapi.BenchmarkSourceLimits, timeout time.Duration) (*Service, error) {
	if pool == nil || checks == nil || limits.CanonicalBytes == 0 || limits.ImportPageItems <= 0 || limits.ImportPageItems >= math.MaxInt32 || timeout <= 0 {
		return nil, errors.New("benchmark service dependencies are required")
	}
	service := &Service{pool: pool, checks: checks, refused: append([]RefusedRelease{}, refused...), timeout: timeout, importPageItems: limits.ImportPageItems}
	for _, release := range releases {
		switch {
		case release.Title == "" || release.Revision.id == "":
			return nil, errors.New("benchmark release is invalid")
		case uint64(len(release.Revision.canonical)) > limits.CanonicalBytes:
			service.refused = append(service.refused, RefusedRelease{Name: release.Revision.document.Baseline.ID, Code: RefusedReleaseOversized})
		default:
			service.releases = append(service.releases, release)
		}
	}
	return service, nil
}

// Refused is the shipped releases that are not offered, with why.
func (service *Service) Refused() []RefusedRelease { return slices.Clone(service.refused) }

// Counts are a revision's rules by disposition. They describe the mapping, not
// any device.
type Counts struct {
	Enforceable int `json:"enforceable"`
	CheckOnly   int `json:"checkOnly"`
	Unsupported int `json:"unsupported"`
}

// Summary is one shipped release.
type Summary struct {
	Title    string   `json:"title"`
	Revision string   `json:"revision"`
	Release  string   `json:"release"`
	Baseline Baseline `json:"baseline"`
	Counts   Counts   `json:"counts"`
}

// ImportRecord is one import: an append-only version of a baseline. The check
// policy holds its posture checks. CheckPolicyRevision is the policy revision the
// import created and CheckPolicyCurrentRevision the one it is at now: when they
// differ an Owner has since changed or ended the policy. CheckPolicyRetired says
// it was ended.
type ImportRecord struct {
	ID                         string    `json:"id"`
	BaselineID                 string    `json:"baselineId"`
	Version                    int       `json:"version"`
	Revision                   string    `json:"revision"`
	CheckPolicyID              string    `json:"checkPolicyId"`
	CheckPolicyName            string    `json:"checkPolicyName"`
	CheckPolicyRetired         bool      `json:"checkPolicyRetired"`
	CheckPolicyRevision        int       `json:"checkPolicyRevision"`
	CheckPolicyCurrentRevision int       `json:"checkPolicyCurrentRevision"`
	ImportedBy                 string    `json:"importedBy"`
	ImportedAt                 time.Time `json:"importedAt"`
}

// CatalogueRelease carries the import status independently of the history page.
type CatalogueRelease struct {
	Summary
	LatestImportVersion int  `json:"latestImportVersion"`
	HasLiveImport       bool `json:"hasLiveImport"`
}

// Catalogue is the shipped releases, the refused releases and one page of
// imports, newest first. NextCursor is nil at the end of history.
type Catalogue struct {
	Releases        []CatalogueRelease `json:"releases"`
	RefusedReleases []RefusedRelease   `json:"refusedReleases"`
	Imports         []ImportRecord     `json:"imports"`
	NextCursor      *string            `json:"nextCursor"`
}

// Detail is one revision with every rule.
type Detail struct {
	Summary
	Shipped     bool           `json:"shipped"`
	Source      Source         `json:"source"`
	Attribution string         `json:"attribution"`
	Scope       Scope          `json:"scope"`
	Rules       []RevisionRule `json:"rules"`
}

func summarise(title string, revision Revision) Summary {
	summary := Summary{Title: title, Revision: revision.id, Release: revision.document.Source.Release, Baseline: revision.document.Baseline}
	for _, rule := range revision.rules {
		switch rule.Disposition {
		case Enforceable:
			summary.Counts.Enforceable++
		case CheckOnly:
			summary.Counts.CheckOnly++
		default:
			summary.Counts.Unsupported++
		}
	}
	return summary
}

// read runs a read-only snapshot under fleet.read, as the posture reads do.
func (service *Service) read(ctx context.Context, session auth.Session, operation func(context.Context, pgx.Tx) error) error {
	ctx, cancel := context.WithTimeout(ctx, service.timeout)
	defer cancel()
	err := store.WithTx(ctx, service.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return err
		}
		if auth.RequireActorCapabilityRead(ctx, tx, session, now, authz.FleetRead) != nil {
			return posture.ErrForbidden
		}
		return operation(ctx, tx)
	})
	switch {
	case err == nil, errors.Is(err, posture.ErrForbidden), errors.Is(err, posture.ErrNotFound):
		return err
	default:
		return posture.ErrUnavailable
	}
}

// importStatusSQL takes the latest version from the baseline/version index and
// checks for a live import from the bounded live policy set, not from history.
// The lateral limit keeps each match a lookup by the unique check_policy_id.
const importStatusSQL = `SELECT COALESCE((SELECT version FROM compliance_benchmark_imports WHERE baseline_id = $1 ORDER BY version DESC LIMIT 1), 0),
 EXISTS (SELECT 1 FROM compliance_check_policies policy
 JOIN LATERAL (SELECT 1 FROM compliance_benchmark_imports imported
  WHERE imported.check_policy_id = policy.id AND imported.baseline_id = $1 AND imported.revision = $2 LIMIT 1) imported ON true
 WHERE policy.retired_at IS NULL)`

func importCursor(record ImportRecord) string {
	return record.ImportedAt.Format(time.RFC3339Nano) + "~" + record.ID
}

func parseImportCursor(cursor string) (pgtype.Timestamptz, uuid.UUID, error) {
	if cursor == "" {
		return pgtype.Timestamptz{InfinityModifier: pgtype.Infinity, Valid: true}, uuid.Nil, nil
	}
	stamp, key, _ := strings.Cut(cursor, "~")
	at, stampErr := time.Parse(time.RFC3339Nano, stamp)
	id, idErr := canonicalid.Read(key)
	if stampErr != nil || stamp != at.UTC().Format(time.RFC3339Nano) || idErr != nil || key != id.String() {
		return pgtype.Timestamptz{}, uuid.Nil, posture.ErrInvalidInput
	}
	return pgtype.Timestamptz{Time: at, Valid: true}, id, nil
}

// Catalogue lists releases and one page of imports after cursor. An empty
// cursor starts at the newest import.
func (service *Service) Catalogue(ctx context.Context, session auth.Session, cursor string) (Catalogue, error) {
	before, beforeID, err := parseImportCursor(cursor)
	if err != nil {
		return Catalogue{}, err
	}
	catalogue := Catalogue{Releases: make([]CatalogueRelease, 0, len(service.releases)), RefusedReleases: append([]RefusedRelease{}, service.refused...), Imports: []ImportRecord{}}
	err = service.read(ctx, session, func(ctx context.Context, tx pgx.Tx) error {
		for _, release := range service.releases {
			item := CatalogueRelease{Summary: summarise(release.Title, release.Revision)}
			if err := tx.QueryRow(ctx, importStatusSQL, item.Baseline.ID, item.Revision).Scan(&item.LatestImportVersion, &item.HasLiveImport); err != nil {
				return err
			}
			catalogue.Releases = append(catalogue.Releases, item)
		}
		rows, err := tx.Query(ctx, `SELECT imported.id, imported.baseline_id, imported.version, imported.revision, imported.check_policy_id, policy.name, policy.retired_at IS NOT NULL, imported.check_policy_revision, policy.current_revision, imported.imported_by_user_id, imported.imported_at
 FROM (SELECT id, baseline_id, version, revision, check_policy_id, check_policy_revision, imported_by_user_id, imported_at
  FROM compliance_benchmark_imports WHERE (imported_at, id) < ($1::timestamptz, $2::uuid)
  ORDER BY imported_at DESC, id DESC LIMIT $3) imported
 JOIN LATERAL (SELECT name, retired_at, current_revision FROM compliance_check_policies WHERE id = imported.check_policy_id LIMIT 1) policy ON true
 ORDER BY imported.imported_at DESC, imported.id DESC`, before, beforeID, service.importPageItems+1)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var record ImportRecord
			var id, policy, by uuid.UUID
			if err := rows.Scan(&id, &record.BaselineID, &record.Version, &record.Revision, &policy, &record.CheckPolicyName, &record.CheckPolicyRetired, &record.CheckPolicyRevision, &record.CheckPolicyCurrentRevision, &by, &record.ImportedAt); err != nil {
				return err
			}
			record.ID, record.CheckPolicyID, record.ImportedBy, record.ImportedAt = id.String(), policy.String(), by.String(), record.ImportedAt.UTC()
			catalogue.Imports = append(catalogue.Imports, record)
		}
		return rows.Err()
	})
	if err != nil {
		return Catalogue{}, err
	}
	if len(catalogue.Imports) > service.importPageItems {
		catalogue.Imports = catalogue.Imports[:service.importPageItems]
		next := importCursor(catalogue.Imports[service.importPageItems-1])
		catalogue.NextCursor = &next
	}
	return catalogue, nil
}

// find is the shipped release of a revision, or the revision an import
// recorded. A shipped revision is still read under the caller's authority.
func (service *Service) find(ctx context.Context, session auth.Session, id string) (Release, bool, error) {
	if !revisionPattern.MatchString(id) {
		return Release{}, false, posture.ErrInvalidInput
	}
	var found Release
	shipped := false
	err := service.read(ctx, session, func(ctx context.Context, tx pgx.Tx) error {
		for _, release := range service.releases {
			if release.Revision.id == id {
				found, shipped = release, true
				return nil
			}
		}
		var canonical []byte
		err := tx.QueryRow(ctx, `SELECT canonical FROM compliance_benchmark_imports WHERE revision = $1 ORDER BY version DESC LIMIT 1`, id).Scan(&canonical)
		if errors.Is(err, pgx.ErrNoRows) {
			return posture.ErrNotFound
		}
		if err != nil {
			return err
		}
		revision, err := Stored(id, canonical)
		if err != nil {
			return err
		}
		found = Release{Title: revision.document.Baseline.ID, Revision: revision}
		return nil
	})
	return found, shipped, err
}

// Detail reads one shipped or imported revision.
func (service *Service) Detail(ctx context.Context, session auth.Session, id string) (Detail, error) {
	release, shipped, err := service.find(ctx, session, id)
	if err != nil {
		return Detail{}, err
	}
	revision := release.Revision
	return Detail{Summary: summarise(release.Title, revision), Shipped: shipped, Source: revision.document.Source, Attribution: revision.document.Attribution,
		Scope: revision.document.Scope, Rules: revision.Rules()}, nil
}

// DeviceReport is a Report with the posture read it came from: its time, and
// the check policies the results' sources index.
type DeviceReport struct {
	Report
	AsOf          time.Time               `json:"asOf"`
	CheckPolicies []posture.AppliedPolicy `json:"checkPolicies"`
}

// Device is the revision's rules for one enrolment, from the posture service's
// own read: device and cohort exceptions are already applied there.
func (service *Service) Device(ctx context.Context, session auth.Session, id, enrolmentID string) (DeviceReport, error) {
	release, _, err := service.find(ctx, session, id)
	if err != nil {
		return DeviceReport{}, err
	}
	view, err := service.checks.Device(ctx, session, enrolmentID)
	if err != nil {
		return DeviceReport{}, err
	}
	return DeviceReport{Report: release.Revision.Report(enrolmentID, &view.Device), AsOf: view.AsOf, CheckPolicies: view.CheckPolicies}, nil
}

// FleetRule is one mapped rule across every Mac that has a posture verdict:
// how many are in each posture rule state, how many gave no verdict for the
// exact binding, and how many are not on the macOS version the revision was
// reviewed for.
type FleetRule struct {
	ID            string                    `json:"id"`
	States        map[posture.RuleState]int `json:"states"`
	Unavailable   int                       `json:"unavailable"`
	NotApplicable int                       `json:"notApplicable"`
}

// FleetReport is every mapped rule of a revision. It has no total across
// rules: no count of rules is a verdict on a benchmark.
type FleetReport struct {
	Revision string      `json:"revision"`
	AsOf     time.Time   `json:"asOf"`
	Macs     int         `json:"macs"`
	Rules    []FleetRule `json:"rules"`
}

// Fleet counts each mapped rule's posture results.
func (service *Service) Fleet(ctx context.Context, session auth.Session, id string) (FleetReport, error) {
	release, _, err := service.find(ctx, session, id)
	if err != nil {
		return FleetReport{}, err
	}
	report := FleetReport{Revision: id, Rules: []FleetRule{}}
	index := map[string]int{}
	for _, rule := range release.Revision.rules {
		if rule.Posture != nil {
			index[rule.ID] = len(report.Rules)
			report.Rules = append(report.Rules, FleetRule{ID: rule.ID, States: map[posture.RuleState]int{}})
		}
	}
	report.AsOf, err = service.checks.VisitFleet(ctx, session, func(device posture.Device) error {
		if device.Platform != "macos" {
			return nil
		}
		report.Macs++
		for _, line := range release.Revision.Report(device.EnrolmentID, &device).Rules {
			at, mapped := index[line.ID]
			switch {
			case !mapped:
			case line.Evidence == EvidenceNotApplicable:
				report.Rules[at].NotApplicable++
			case line.Result == nil:
				report.Rules[at].Unavailable++
			default:
				report.Rules[at].States[line.Result.State]++
			}
		}
		return nil
	})
	if err != nil {
		return FleetReport{}, err
	}
	return report, nil
}

// Profile renders the revision's configurations for the existing profile
// assignment paths. Only a shipped revision is rendered: an old import's
// bindings may no longer be the ones the product validates.
func (service *Service) Profile(ctx context.Context, session auth.Session, id string) ([]byte, error) {
	release, shipped, err := service.find(ctx, session, id)
	if err != nil {
		return nil, err
	}
	if !shipped {
		return nil, posture.ErrConflict
	}
	raw, err := release.Revision.Profile(release.Title)
	if errors.Is(err, ErrNoConfiguration) {
		return nil, posture.ErrNotFound
	}
	if err != nil {
		return nil, posture.ErrUnavailable
	}
	return raw, nil
}

// Import records one shipped revision as the baseline's next version and
// creates its posture checks as a new check policy assigned to no group, in one
// transaction. It changes what no device is held to and grants no exception:
// an Owner assigns the policy and the configurations through their own paths.
// A revision whose imported policy is still live is not imported twice.
func (service *Service) Import(ctx context.Context, session auth.Session, id, checkPolicyName string) (ImportRecord, error) {
	if !revisionPattern.MatchString(id) {
		return ImportRecord{}, posture.ErrInvalidInput
	}
	at := slices.IndexFunc(service.releases, func(release Release) bool { return release.Revision.id == id })
	if at < 0 {
		return ImportRecord{}, posture.ErrNotFound
	}
	revision := service.releases[at].Revision
	var rules []string
	for _, rule := range revision.rules {
		if rule.Posture != nil && !slices.Contains(rules, rule.Posture.RuleID) {
			rules = append(rules, rule.Posture.RuleID)
		}
	}
	record := ImportRecord{ID: uuid.NewString(), BaselineID: revision.document.Baseline.ID, Revision: id}
	creation, err := service.checks.CreateCheckPolicyWith(ctx, session, posture.CheckPolicyRequest{Name: checkPolicyName, Platform: "macos", RuleIDs: rules, GroupIDs: []string{}},
		func(ctx context.Context, tx pgx.Tx, created posture.CheckPolicyCreation) error {
			// The creation lock is held, so the version and the check for a
			// live import cannot race another import.
			var live bool
			if err := tx.QueryRow(ctx, importStatusSQL, record.BaselineID, id).Scan(&record.Version, &live); err != nil {
				return err
			}
			if live {
				return posture.ErrConflict
			}
			record.Version++
			record.CheckPolicyID, record.ImportedBy, record.ImportedAt = created.ID.String(), created.Actor.String(), created.At.UTC()
			record.CheckPolicyRevision = created.Revision
			_, err := tx.Exec(ctx, `INSERT INTO compliance_benchmark_imports (id, baseline_id, version, revision, canonical, check_policy_id, check_policy_revision, imported_by_user_id, imported_at)
 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`, uuid.MustParse(record.ID), record.BaselineID, record.Version, id, revision.canonical, created.ID, created.Revision, created.Actor, created.At)
			var pgErr *pgconn.PgError
			if errors.As(err, &pgErr) && pgErr.Code == "23505" {
				return posture.ErrConflict
			}
			return err
		})
	if err != nil {
		return ImportRecord{}, err
	}
	record.CheckPolicyName = creation.Name
	record.CheckPolicyCurrentRevision = creation.Revision
	return record, nil
}

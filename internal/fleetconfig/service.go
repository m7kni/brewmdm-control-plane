package fleetconfig

import (
	"bytes"
	"context"
	"errors"
	"sort"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/runtimesettings"
)

var ErrForbidden = errors.New("fleet configuration authority required")

// Queryer deliberately offers no pool, Begin, Exec or connection escape hatch.
// SQL remains protected by PostgreSQL READ ONLY, not by query-text filtering.
type Queryer interface {
	Query(context.Context, string, ...any) (pgx.Rows, error)
	QueryRow(context.Context, string, ...any) pgx.Row
	TransactionTimestamp() time.Time
	Tx() pgx.Tx
}
type transactionQueryer struct {
	tx        pgx.Tx
	timestamp time.Time
}

func (q transactionQueryer) Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error) {
	return q.tx.Query(ctx, sql, args...)
}
func (q transactionQueryer) QueryRow(ctx context.Context, sql string, args ...any) pgx.Row {
	return q.tx.QueryRow(ctx, sql, args...)
}
func (q transactionQueryer) TransactionTimestamp() time.Time { return q.timestamp }

// Tx is the read's own transaction, for a domain that reads through one.
func (q transactionQueryer) Tx() pgx.Tx { return q.tx }

type Validator interface {
	DecodeAndCanonicalize(Input) (ValidatedBundle, error)
}
type SnapshotLoader interface {
	Load(context.Context, Queryer, Scope, Limits) (*Snapshot, error)
}
type ReadOnlyPlanner interface {
	PlanSnapshot(context.Context, *Snapshot, ValidatedBundle) (Plan, error)
}
type SameSnapshotAdapter struct {
	Validator Validator
	Loader    SnapshotLoader
	Planner   ReadOnlyPlanner
}

func (adapter SameSnapshotAdapter) load(ctx context.Context, q Queryer, scope Scope, limits Limits) (*Snapshot, error) {
	if adapter.Validator == nil || adapter.Loader == nil || adapter.Planner == nil || q == nil {
		return nil, failure("unavailable")
	}
	var readOnly, isolation string
	if q.QueryRow(ctx, "SHOW transaction_read_only").Scan(&readOnly) != nil || readOnly != "on" || q.QueryRow(ctx, "SHOW transaction_isolation").Scan(&isolation) != nil || isolation != "repeatable read" {
		return nil, failure("unavailable")
	}
	snapshot, err := adapter.Loader.Load(ctx, q, scope, limits)
	if err != nil {
		return nil, err
	}
	if snapshot == nil {
		return nil, failure("unavailable")
	}
	return snapshot, nil
}
func (adapter SameSnapshotAdapter) Export(ctx context.Context, q Queryer, request ExportRequest, limits Limits) (ExportResponse, error) {
	snapshot, err := adapter.load(ctx, q, request.Scope, limits)
	if err != nil {
		return ExportResponse{}, err
	}
	root := Fleet{APIVersion: APIVersion, Kind: "Fleet", Instance: snapshot.Instance, SourceRevision: request.SourceRevision, Scope: request.Scope, Resources: []ResourceRef{}}
	input := Input{Files: make([]File, 0, len(snapshot.Resources))}
	paths := map[string]bool{}
	for _, resource := range snapshot.Resources {
		if resource.deleteObservation != nil {
			return ExportResponse{}, failure("unrepresentable-resource")
		}
		if paths[resource.Path] {
			return ExportResponse{}, failure("unavailable")
		}
		paths[resource.Path] = true
		root.Resources = append(root.Resources, ResourceRef{Path: resource.Path, SHA256: hashHex(resource.Canonical)})
		input.Files = append(input.Files, File{Path: resource.Path, Content: resource.Canonical})
	}
	sort.Slice(root.Resources, func(i, j int) bool { return root.Resources[i].Path < root.Resources[j].Path })
	sort.Slice(input.Files, func(i, j int) bool { return input.Files[i].Path < input.Files[j].Path })
	raw, err := CanonicalJSON(root)
	if err != nil {
		return ExportResponse{}, failure("unavailable")
	}
	input.Root = File{Path: "fleet.json", Content: raw}
	bundle, err := adapter.Validator.DecodeAndCanonicalize(input)
	if err != nil {
		return ExportResponse{}, failure("unavailable")
	}
	plan, err := adapter.Planner.PlanSnapshot(ctx, snapshot, bundle)
	if err != nil {
		return ExportResponse{}, err
	}
	// The production query-free planner receives this exact snapshot pointer.
	// The predicate also defends the adapter seam against a faulty future planner.
	if len(plan.Entries) != len(snapshot.Resources) {
		return ExportResponse{}, failure("export-round-trip-conflict")
	}
	live := map[string]LiveResource{}
	for _, r := range snapshot.Resources {
		live[r.Key] = r
	}
	for _, entry := range plan.Entries {
		r, ok := live[entry.Key]
		if !ok || entry.Kind != r.Kind || entry.Action != "noop" || entry.ObservedRevision == nil || *entry.ObservedRevision != r.Revision || !bytes.Equal(entry.Before, r.Canonical) || !bytes.Equal(entry.After, r.Canonical) {
			return ExportResponse{}, failure("export-round-trip-conflict")
		}
		delete(live, entry.Key)
	}
	files := bundle.transport()
	return ExportResponse{APIVersion: APIVersion, BundleDigest: bundle.BundleDigest, Root: files.Root, Files: files.Files}, nil
}
func (adapter SameSnapshotAdapter) Plan(ctx context.Context, q Queryer, bundle ValidatedBundle, limits Limits) (Plan, error) {
	snapshot, err := adapter.load(ctx, q, bundle.Fleet.Scope, limits)
	if err != nil {
		return Plan{}, err
	}
	return adapter.Planner.PlanSnapshot(ctx, snapshot, bundle)
}

type Service struct {
	pool     *pgxpool.Pool
	limits   Limits
	settings *runtimesettings.Store
	// gitCredential is nil where no custody is composed: only a public
	// repository can then be read.
	gitCredential *runtimesettings.GitCredential
	// readTimeout is zero where the published read limit applies.
	readTimeout time.Duration
}

// UseReadTimeout replaces the published read limit before the service is mounted.
// Only a test does so: the race detector makes a large read about ten times slower.
func (service *Service) UseReadTimeout(timeout time.Duration) { service.readTimeout = timeout }

// UseGitCredential supplies the saved repository token before the service is
// mounted. Only the saved repository is read with it.
func (service *Service) UseGitCredential(credential *runtimesettings.GitCredential) {
	service.gitCredential = credential
}

func NewService(pool *pgxpool.Pool, limits Limits) (*Service, error) {
	if !boundsAvailable() || pool == nil || limits.MaximumTargets <= 0 {
		return nil, errors.New("fleet configuration dependencies required")
	}
	return &Service{pool: pool, limits: limits, settings: runtimesettings.NewStore(pool, runtimesettings.Shipped)}, nil
}

// AuthorizeBrowser rejects role/scope failures before a browser route consumes
// its rate window. ExportBrowser/PlanBrowser revalidate in the domain snapshot.
func (service *Service) AuthorizeBrowser(ctx context.Context, session auth.Session, capability authz.Capability) error {
	if capability != authz.FleetConfigExport && capability != authz.FleetConfigPlan {
		return ErrForbidden
	}
	return service.read(ctx, &session, capability, func(context.Context, Queryer) error { return nil })
}
func (service *Service) Export(ctx context.Context, request ExportRequest) (ExportResponse, error) {
	return service.export(ctx, nil, request)
}
func (service *Service) ExportBrowser(ctx context.Context, session auth.Session, request ExportRequest) (ExportResponse, error) {
	return service.export(ctx, &session, request)
}
func (service *Service) Plan(ctx context.Context, request PlanRequest) (Plan, error) {
	return service.plan(ctx, nil, request)
}
func (service *Service) PlanBrowser(ctx context.Context, session auth.Session, request PlanRequest) (Plan, error) {
	return service.plan(ctx, &session, request)
}
func (service *Service) export(ctx context.Context, session *auth.Session, request ExportRequest) (ExportResponse, error) {
	scope, err := ValidateScope(request.Scope)
	if err != nil || !validSourceRevision(request.SourceRevision) {
		return ExportResponse{}, invalid()
	}
	request.Scope = scope
	var response ExportResponse
	err = service.read(ctx, session, authz.FleetConfigExport, func(ctx context.Context, q Queryer) error {
		adapter := SameSnapshotAdapter{Validator: Codec{Limits: service.limits}, Loader: PostgresLoader{reportOmissions: request.ReportOmissions}, Planner: Planner{}}
		var err error
		response, err = adapter.Export(ctx, q, request, service.limits)
		return err
	})
	if err != nil {
		return ExportResponse{}, err
	}
	return response, nil
}
func (service *Service) plan(ctx context.Context, session *auth.Session, request PlanRequest) (Plan, error) {
	input, err := request.input()
	if err != nil {
		return Plan{}, err
	}
	codec := Codec{Limits: service.limits}
	bundle, err := codec.DecodeAndCanonicalize(input)
	if err != nil {
		return Plan{}, err
	}
	var plan Plan
	err = service.read(ctx, session, authz.FleetConfigPlan, func(ctx context.Context, q Queryer) error {
		adapter := SameSnapshotAdapter{Validator: codec, Loader: PostgresLoader{Documents: bundle.Documents, ExpectedInstance: bundle.Fleet.Instance, Adopt: bundle.Fleet.Adopt}, Planner: Planner{}}
		var err error
		plan, err = adapter.Plan(ctx, q, bundle, service.limits)
		return err
	})
	var reference GitReferenceRefusal
	if errors.As(err, &reference) {
		// A supplied tree adopts through its own fleet.json, not a repeated request.
		return Plan{}, GitReferenceRefusal{cause: reference.cause}
	}
	if err != nil {
		return Plan{}, err
	}
	return plan, nil
}

// read runs fn in one repeatable-read snapshot. fn must query with the context it
// is given, which carries the read limit; the caller's own context does not.
func (service *Service) read(ctx context.Context, session *auth.Session, capability authz.Capability, fn func(context.Context, Queryer) error) error {
	// A local bounded domain read never inherits an unbounded HTTP lifetime.
	limit := time.Duration(fleetBounds.DomainReadTimeoutSeconds) * time.Second // #nosec G115 -- limits authorities reject values at or above MaxInt64.
	if service.readTimeout > 0 {
		limit = service.readTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	tx, err := service.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return failure("unavailable")
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var timestamp time.Time
	if tx.QueryRow(ctx, "SELECT transaction_timestamp()").Scan(&timestamp) != nil {
		return failure("unavailable")
	}
	if actor, delegated := auth.AdmittedAgent(ctx); delegated {
		session = &actor
	}
	if session != nil {
		if err = auth.RequireActorCapabilityRead(ctx, tx, *session, timestamp, capability); err != nil {
			if errors.Is(err, auth.ErrSessionUnavailable) {
				return ErrForbidden
			}
			return failure("unavailable")
		}
	}
	if err = fn(ctx, transactionQueryer{tx: tx, timestamp: timestamp}); err != nil {
		return err
	}
	if tx.Commit(ctx) != nil {
		return failure("unavailable")
	}
	return nil
}

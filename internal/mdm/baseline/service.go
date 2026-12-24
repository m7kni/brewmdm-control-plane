package baseline

import (
	"context"
	"errors"
	"math"
	"slices"

	"github.com/google/uuid"

	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
)

// Audit event names. The ledger is value-free by construction.
const (
	AuditBindingSaved = "binding-saved"
	AuditBindingRead  = "binding-read"
	AuditExportServed = "export-served"
	AuditDiffServed   = "diff-served"
)

// Document formats of the two owner listings.
const (
	RevisionsFormat = "brewmdm.macos-baseline.revisions.v1"
	BindingsFormat  = "brewmdm.macos-baseline.bindings.v1"
)

// AuditEvent is one central audit fact (internal/audit mdm.baseline.*). An
// empty Name means the read is authorised but not audited. Only labels the service took from its own
// catalogue, the template name, a binding revision and a byte count can be set.
type AuditEvent struct {
	Name             string
	Template         Template
	ManifestRevision string
	ToRevision       string
	BindingRevision  int64
	ResponseBytes    int
}

// Repository is the persistence and authority boundary. Every method checks
// the owner capability and appends its central audit fact in the same
// transaction as the work it authorises.
type Repository interface {
	// SaveBinding authorises, then calls seal outside any transaction (key
	// custody never runs under a held connection or lock) with the revision the
	// row will take and its record id, and stores and audits the result. seal
	// may be called again if a concurrent save moved the revision.
	SaveBinding(ctx context.Context, session auth.Session, seal func(revision int64, id uuid.UUID) (SealedBinding, int, int, error)) (BindingSummary, error)
	// ReadBinding returns one sealed revision and audits the read.
	ReadBinding(ctx context.Context, session auth.Session, revision int64) (StoredBinding, error)
	// ListBindings returns up to limit summaries after the cursor (value-free, not audited).
	ListBindings(ctx context.Context, session auth.Session, after int64, limit int) ([]BindingSummary, error)
	// Serve checks the read capability, runs produce, and audits the served
	// document in the transaction that releases it.
	Serve(ctx context.Context, session auth.Session, event func(size int) AuditEvent, produce func() ([]byte, error)) ([]byte, error)
}

// Catalogue is the set of immutable published revisions.
type Catalogue interface {
	Revisions() ([]PublishedRevision, error)
	Manifest(revision string) (Manifest, error)
}

type publishedCatalogue struct{}

// PublishedCatalogue serves the revisions pinned in published_revisions.lock.
func PublishedCatalogue() Catalogue { return publishedCatalogue{} }

func (publishedCatalogue) Revisions() ([]PublishedRevision, error) {
	return parsePublishedRevisions(publishedRevisionsLock)
}

func (publishedCatalogue) Manifest(revision string) (Manifest, error) {
	if !revisionPattern.MatchString(revision) {
		return Manifest{}, ErrInvalidRequest
	}
	manifest, err := Published(revision)
	if err != nil {
		return Manifest{}, ErrRevisionNotFound
	}
	return manifest, nil
}

// Service stores tenant binding revisions and serves the owner baseline
// export and diff. It never returns a bound value to a caller other than
// LoadBinding, which exists for the in-process preview and publish path.
type Service struct {
	repository    Repository
	custody       Custody
	catalogue     Catalogue
	pageItems     int
	responseBytes int
}

// NewService wires the service. All three dependencies are required, and the
// page size and response cap come from the Owner API limits source
// (api/admin-api-limits.v1.json pageItems and responseBytes), like every other
// owner read.
func NewService(repository Repository, custody Custody, catalogue Catalogue, limits adminapi.Limits) (*Service, error) {
	if repository == nil || custody == nil || catalogue == nil {
		return nil, errors.New("baseline service dependencies are required")
	}
	if limits.PageItems == 0 || limits.PageItems >= math.MaxInt32 || limits.ResponseBytes == 0 || limits.ResponseBytes >= math.MaxInt32 {
		return nil, errors.New("baseline service limits are invalid")
	}
	return &Service{repository: repository, custody: custody, catalogue: catalogue, pageItems: int(limits.PageItems), responseBytes: int(limits.ResponseBytes)}, nil // #nosec G115 -- both checked below MaxInt32 above.
}

// SaveBinding seals and stores a new immutable binding revision. The revision
// number in b is ignored; the store assigns the next one. The returned summary
// carries no value.
func (s *Service) SaveBinding(ctx context.Context, session auth.Session, b Binding) (BindingSummary, error) {
	if err := ValidateBinding(b); err != nil {
		return BindingSummary{}, err
	}
	return s.repository.SaveBinding(ctx, session, func(revision int64, id uuid.UUID) (SealedBinding, int, int, error) {
		sealed, err := sealBinding(ctx, s.custody, id, revision, b)
		return sealed, len(b.Values), len(b.PPPC), err
	})
}

// LoadBinding opens one stored revision for the in-process preview and
// publish path. It is not reachable from any route.
func (s *Service) LoadBinding(ctx context.Context, session auth.Session, revision int64) (Binding, error) {
	if revision < 1 {
		return Binding{}, ErrBindingNotFound
	}
	stored, err := s.repository.ReadBinding(ctx, session, revision)
	if err != nil {
		return Binding{}, err
	}
	return openBinding(ctx, s.custody, stored)
}

// BindingPage is one bounded page of binding revision summaries.
type BindingPage struct {
	Format     string           `json:"format"`
	Revisions  []BindingSummary `json:"revisions"`
	NextCursor int64            `json:"nextCursor,omitempty"`
}

// ListBindings pages binding revision summaries in ascending revision order.
func (s *Service) ListBindings(ctx context.Context, session auth.Session, after int64, limit int) (BindingPage, error) {
	if after < 0 || limit < 1 || limit > s.pageItems {
		return BindingPage{}, ErrInvalidRequest
	}
	summaries, err := s.repository.ListBindings(ctx, session, after, limit+1)
	if err != nil {
		return BindingPage{}, err
	}
	page := BindingPage{Format: BindingsFormat, Revisions: []BindingSummary{}}
	if len(summaries) > limit {
		summaries = summaries[:limit]
		page.NextCursor = summaries[len(summaries)-1].Revision
	}
	page.Revisions = append(page.Revisions, summaries...)
	return page, nil
}

// File is a deterministic owner download.
type File struct {
	Name string
	Body []byte
}

// Export serves the allowlisted projection of one published revision's template.
func (s *Service) Export(ctx context.Context, session auth.Session, revision string, template Template) (File, error) {
	if !template.valid() {
		return File{}, ErrInvalidRequest
	}
	manifest, err := s.catalogue.Manifest(revision)
	if err != nil {
		return File{}, err
	}
	name, err := ExportFilename(manifest, template)
	if err != nil {
		return File{}, ErrInvalidRequest
	}
	body, err := s.repository.Serve(ctx, session,
		func(size int) AuditEvent {
			return AuditEvent{Name: AuditExportServed, Template: template, ManifestRevision: manifest.Revision, ResponseBytes: size}
		},
		func() ([]byte, error) {
			encoded, err := Export(manifest, template, nil)
			return boundedDocument(encoded, err, s.responseBytes)
		})
	if err != nil {
		return File{}, err
	}
	return File{Name: name, Body: body}, nil
}

// Diff serves the deterministic comparison of two published revisions.
func (s *Service) Diff(ctx context.Context, session auth.Session, from, to string) (File, error) {
	fromManifest, err := s.catalogue.Manifest(from)
	if err != nil {
		return File{}, err
	}
	toManifest, err := s.catalogue.Manifest(to)
	if err != nil {
		return File{}, err
	}
	name, err := DiffFilename(fromManifest, toManifest)
	if err != nil {
		return File{}, ErrInvalidRequest
	}
	body, err := s.repository.Serve(ctx, session,
		func(size int) AuditEvent {
			return AuditEvent{Name: AuditDiffServed, ManifestRevision: fromManifest.Revision, ToRevision: toManifest.Revision, ResponseBytes: size}
		},
		func() ([]byte, error) {
			encoded, err := Diff(fromManifest, toManifest)
			return boundedDocument(encoded, err, s.responseBytes)
		})
	if err != nil {
		return File{}, err
	}
	return File{Name: name, Body: body}, nil
}

// RevisionsDocument lists the published revisions so a caller can choose two.
type RevisionsDocument struct {
	Format    string              `json:"format"`
	Revisions []PublishedRevision `json:"revisions"`
}

// Revisions serves the published revision labels and content digests.
func (s *Service) Revisions(ctx context.Context, session auth.Session) ([]byte, error) {
	revisions, err := s.catalogue.Revisions()
	if err != nil {
		return nil, ErrUnavailable
	}
	return s.repository.Serve(ctx, session,
		func(int) AuditEvent { return AuditEvent{} },
		func() ([]byte, error) {
			encoded, err := encodeDocument(RevisionsDocument{Format: RevisionsFormat, Revisions: slices.Clone(revisions)})
			return boundedDocument(encoded, err, s.responseBytes)
		})
}

func boundedDocument(encoded []byte, err error, maximum int) ([]byte, error) {
	if err != nil {
		return nil, ErrUnavailable
	}
	if len(encoded) > maximum {
		return nil, ErrTooLarge
	}
	return encoded, nil
}

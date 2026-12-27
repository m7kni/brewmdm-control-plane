// Package pkgcatalogue is the managed signed macOS package catalogue (#1132):
// catalogue items, immutable verified revisions of their package bytes, and
// explicit approval and promotion of a revision. The design contract is
// docs/design/managed-macos-package-catalogue.md.
//
// Production composition (#1606) turns admission on with storage under the
// server's data directory and Apple's built-in Developer ID trust roots
// (appletrust), approving the publisher teams of the shipped titles (titles)
// and of the Owner's list in Settings. A revision admitted from a versioned
// vendor HTTPS URL is delivered from that URL through the enterprise
// application producer; any other revision needs a separately composed private
// hosted delivery. The served catalogue does not select it.
package pkgcatalogue

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/codeownership"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/appinstall"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/cataloguewake"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/deliveryurl"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/inventory"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue/flatpkg"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue/titles"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/thirdpartypatcher"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/thirdpartypatcher/aaprelease"
	"github.com/m7kni/brewmdm-control-plane/internal/pgconv"
	"github.com/m7kni/brewmdm-control-plane/internal/policy"
	storepkg "github.com/m7kni/brewmdm-control-plane/internal/store"
)

var (
	ErrInvalid   = errors.New("invalid package catalogue request")
	ErrForbidden = errors.New("package catalogue request forbidden")
	ErrNotFound  = errors.New("package catalogue entry not found")
	// ErrConflict is changed intent for an existing record: another item
	// already manages the installer or bundle, a named digest does not match
	// the revision, or promotion names an unapproved revision.
	ErrConflict = errors.New("package catalogue request conflicts with recorded state")
	// ErrAdmissionUnavailable means this deployment has no package storage or
	// no usable trust policy, so nothing can be added.
	ErrAdmissionUnavailable = errors.New("package catalogue admission is not enabled")
	// ErrObjectUnavailable is a missing or damaged stored object.
	ErrObjectUnavailable = errors.New("package catalogue object unavailable")
)

// ConflictError is an ErrConflict with a reason an administrator can act on.
// Reason is one of this package's own fixed sentences.
type ConflictError struct{ Reason string }

func (e *ConflictError) Error() string { return ErrConflict.Error() + ": " + e.Reason }
func (e *ConflictError) Unwrap() error { return ErrConflict }

// RefusedError is an upload that failed admission. Reason is one of the
// closed audit refusal reasons; verifier detail is never exposed.
type RefusedError struct{ Reason string }

func (e RefusedError) Error() string { return "package refused: " + e.Reason }

var teamPattern = regexp.MustCompile(`^[A-Z0-9]{10}$`)

// Service is the one catalogue service the console and API share.
type Service struct {
	pool     *pgxpool.Pool
	store    *Store
	policy   flatpkg.TrustPolicy
	maxBytes int64
	appender *audit.PostgresAppender

	// ownerTeams, when set, adds the Owner's approved publishers to the
	// policy's teams each time admission applies them.
	ownerTeams TeamSource
	// source fetches a revision from its vendor URL (source.go); imports
	// bounds how many fetch at once.
	source      *http.Client
	importsOnce sync.Once
	imports     chan struct{}

	apps             *appinstall.Service
	packageOrigin    string
	inventory        *inventory.Service
	selfService      SelfServiceAdmission
	patcherReporting PatcherReportingAuthority
	managedCursorKey [sha256.Size]byte
	policyKeys       policy.WrappingKeyProvider

	// hosted issues and checks signed URLs to the stored packages (hosted.go);
	// hostedClock replaces the database clock in tests.
	hosted      *deliveryurl.Signer
	hostedClock func() time.Time

	// definitionSource is the reviewed file tree a definitions package must
	// hold exactly (definition_admission.go).
	definitionSource func() thirdpartypatcher.DefinitionPayload
	// Reader support is independent of which package is open for admission.
	legacyDefinitionReader thirdpartypatcher.DefinitionPayload
	sharedDefinitionReader thirdpartypatcher.DefinitionPayload
	// patcherNeedsReview reports whether an App Auto-Patch assignment that covers
	// the Mac needs a new review, which holds new patcher work for it.
	patcherNeedsReview func(context.Context, pgx.Tx, uuid.UUID) (bool, error)
}

// NewService returns a catalogue with admission off.
func NewService(pool *pgxpool.Pool) (*Service, error) {
	if pool == nil {
		return nil, ErrInvalid
	}
	reviews, err := thirdpartypatcher.NewService(pool, nil)
	if err != nil {
		return nil, err
	}
	s := &Service{pool: pool, appender: audit.NewPostgresAppender(), definitionSource: thirdpartypatcher.CurrentDefinitionSource,
		legacyDefinitionReader: thirdpartypatcher.LegacyDefinitionSource(), sharedDefinitionReader: thirdpartypatcher.SharedDefinitionSourceV1(), patcherNeedsReview: reviews.NeedsReviewTx}
	if _, err := rand.Read(s.managedCursorKey[:]); err != nil {
		return nil, err
	}
	return s, nil
}

// EnableAdmission turns admission on with the deployment's package storage
// and trust policy. The policy must name trust roots and approved teams. One
// upload is bounded by packageBytes in package-catalogue-limits.v1.json.
func (s *Service) EnableAdmission(store *Store, policy flatpkg.TrustPolicy) error {
	if s == nil || store == nil || !policy.Usable() {
		return ErrAdmissionUnavailable
	}
	limits, err := LimitsV1()
	if err != nil {
		return ErrAdmissionUnavailable
	}
	maxBytes := limits.PackageBytes
	for team := range policy.Teams {
		if !teamPattern.MatchString(team) {
			return ErrAdmissionUnavailable
		}
	}
	s.store, s.policy, s.maxBytes = store, policy, maxBytes
	return nil
}

// LowerMaxPackageBytes narrows the upload bound below the published limit,
// never above it.
func (s *Service) LowerMaxPackageBytes(maxBytes int64) error {
	if !s.admissionEnabled() || maxBytes <= 0 || maxBytes > s.maxBytes {
		return ErrInvalid
	}
	s.maxBytes = maxBytes
	return nil
}

func (s *Service) admissionEnabled() bool { return s != nil && s.store != nil && s.policy.Usable() }

// ItemInput is an operator's new catalogue item.
type ItemInput struct {
	DisplayName            string `json:"displayName"`
	InstallerIdentifier    string `json:"installerIdentifier"`
	PublisherTeamID        string `json:"publisherTeamId"`
	TargetBundleIdentifier string `json:"targetBundleIdentifier"`
	TargetVersionField     string `json:"targetVersionField"`
}

// RevisionRef names the active revision on an item.
type RevisionRef struct {
	ID                 string  `json:"id"`
	Number             int64   `json:"number"`
	TargetVersion      string  `json:"targetVersion"`
	PackageSHA256      string  `json:"packageSha256"`
	MinimumMacOS       *string `json:"minimumMacOS"`
	MinimumMacOSSource *string `json:"minimumMacOSSource"`
}

// Item is one catalogue item.
type Item struct {
	ID                     string       `json:"id"`
	DisplayName            string       `json:"displayName"`
	InstallerIdentifier    string       `json:"installerIdentifier"`
	PublisherTeamID        string       `json:"publisherTeamId"`
	TargetBundleIdentifier string       `json:"targetBundleIdentifier"`
	TargetVersionField     string       `json:"targetVersionField"`
	ActiveRevision         *RevisionRef `json:"activeRevision"`
	CreatedAt              time.Time    `json:"createdAt"`
	RetiredAt              *time.Time   `json:"retiredAt"`
	// DeliveryRoute is the one route that owns the title (#1710): RouteCommand,
	// RouteDeclaration or RoutePatcher.
	DeliveryRoute string  `json:"deliveryRoute"`
	PatcherLabel  *string `json:"patcherLabel"`
}

// Admission tells the console whether uploads can be accepted and which
// publisher teams the deployment trusts.
type Admission struct {
	State           string   `json:"state"`
	PublisherTeams  []string `json:"publisherTeams"`
	MaxPackageBytes int64    `json:"maxPackageBytes"`
}

// Catalogue is the catalogue read.
type Catalogue struct {
	Admission     Admission      `json:"admission"`
	Items         []Item         `json:"items"`
	Truncated     bool           `json:"truncated"`
	CuratedTitles []titles.Title `json:"curatedTitles"`
}

// Signer is the verified signer of a revision.
type Signer struct {
	TeamID     string `json:"teamId"`
	CommonName string `json:"commonName"`
	LeafSHA256 string `json:"leafSha256"`
}

// Verification is a revision's verification provenance.
type Verification struct {
	TOCChecksum     string    `json:"tocChecksum"`
	PolicyVersion   string    `json:"policyVersion"`
	VerifierVersion string    `json:"verifierVersion"`
	VerifiedAt      time.Time `json:"verifiedAt"`
	// Revocation and SigningTime state what the verifier did not establish.
	Revocation  string `json:"revocation"`
	SigningTime string `json:"signingTime"`
}

// Approval records who approved a revision, and when.
type Approval struct {
	At       time.Time `json:"at"`
	ByUserID string    `json:"byUserId"`
}

// Revision is one immutable verified package revision.
type Revision struct {
	ID                 string       `json:"id"`
	ItemID             string       `json:"itemId"`
	Number             int64        `json:"number"`
	PackageSHA256      string       `json:"packageSha256"`
	PackageSize        int64        `json:"packageSize"`
	InstallerVersion   string       `json:"installerVersion"`
	MinimumMacOS       *string      `json:"minimumMacOS"`
	MinimumMacOSSource *string      `json:"minimumMacOSSource"`
	TargetVersion      string       `json:"targetVersion"`
	Signer             Signer       `json:"signer"`
	Verification       Verification `json:"verification"`
	AdmittedAt         time.Time    `json:"admittedAt"`
	AdmittedByUserID   string       `json:"admittedByUserId"`
	Approval           *Approval    `json:"approval"`
	Active             bool         `json:"active"`
	RetiredAt          *time.Time   `json:"retiredAt"`
	// SourceURL is the versioned vendor HTTPS URL the revision was admitted
	// from, which a Mac fetches it from. Null means no stable vendor URL and
	// requires private hosted delivery.
	SourceURL *string `json:"sourceUrl"`
	// ArchiveSource describes the wrapper from the first admission, not a
	// device delivery location. It is absent for directly admitted packages.
	ArchiveSource *ArchiveSource `json:"archiveSource,omitempty"`
}

// ArchiveSource records the received ZIP digest and enough to identify its
// source without retaining a URL path or redirect query.
type ArchiveSource struct {
	DownloadOrigin     string `json:"downloadOrigin"`
	RequestedURLSHA256 string `json:"requestedUrlSha256"`
	ArchiveSHA256      string `json:"archiveSha256"`
}

// Promotion is one change of an item's active revision.
type Promotion struct {
	RevisionID         string    `json:"revisionId"`
	PreviousRevisionID *string   `json:"previousRevisionId"`
	PromotedAt         time.Time `json:"promotedAt"`
	PromotedByUserID   string    `json:"promotedByUserId"`
}

// ItemDetail is one item with a page of its revision history, newest first,
// and its most recent promotions.
type ItemDetail struct {
	Presentation        *Presentation `json:"presentation,omitempty"`
	Scripts             *ItemScripts  `json:"scripts,omitempty"`
	Item                Item          `json:"item"`
	Revisions           []Revision    `json:"revisions"`
	NextRevisionsBefore *int64        `json:"nextRevisionsBefore"`
	Promotions          []Promotion   `json:"promotions"`
	PromotionsTruncated bool          `json:"promotionsTruncated"`
}

// Download is an exact stored revision, already checked against its digest.
type Download struct {
	Body   io.ReadCloser
	Size   int64
	SHA256 [sha256.Size]byte
}

// actor is a browser session, or an admitted agent grant issued by user. An
// agent grant reads with fleet.read and changes the catalogue with
// operations.create or software.manage; its audit facts name the credential, not a session.
type actor struct {
	user, session, token uuid.UUID
	agent                *auth.Session
	// Only the release checker can stage under a saved policy, never promote.
	scheduled *curatedAdmission
	// apply is set for a fleet configuration apply, which has no session.
	apply *codeownership.ApplyActor
}

func browserActor(session auth.Session) (actor, error) {
	user, userErr := canonicalid.Read(session.UserID)
	if userErr != nil || session.SelectedGrant != nil {
		return actor{}, ErrForbidden
	}
	if session.AgentGrant != nil {
		if session.ID != "" || session.Scope != "" {
			return actor{}, ErrForbidden
		}
		return actor{user: user, token: session.AgentGrant.TokenID, agent: &session}, nil
	}
	sid, sidErr := canonicalid.Read(session.ID)
	if session.Scope != authz.GeneralSession || sidErr != nil {
		return actor{}, ErrForbidden
	}
	return actor{user: user, session: sid}, nil
}

// agentUseOf is the credential use behind an agent's session, and null for a person's.
func agentUseOf(session auth.Session) pgtype.UUID {
	if session.AgentGrant == nil {
		return pgtype.UUID{}
	}
	return pgconv.ZeroToNullUUID(session.AgentGrant.UseID)
}

// requireFresh checks fleet-wide operations.create authority for catalogue
// edits, assignments, offers, retirements and reconciliation. Scoped installs
// and retries use resolveScope instead.
func (a actor) requireFresh(ctx context.Context, tx pgx.Tx) (time.Time, error) {
	now, err := storepkg.DatabaseNow(ctx, tx)
	if err != nil {
		return time.Time{}, err
	}
	if a.apply != nil {
		if err := a.apply.Require(ctx, tx, authz.OperationsCreate, authz.FleetRead); errors.Is(err, codeownership.ErrForbidden) {
			return time.Time{}, ErrForbidden
		} else if err != nil {
			return time.Time{}, err
		}
		return now, nil
	}
	if a.agent != nil {
		if err := auth.RequireAgentGrant(ctx, tx, *a.agent, authz.OperationsCreate, true); errors.Is(err, auth.ErrSessionUnavailable) {
			return time.Time{}, ErrForbidden
		} else if err != nil {
			return time.Time{}, err
		}
		return now, nil
	}
	if err := auth.RequireFleetSessionCapabilities(ctx, tx, a.user, a.session, now, false, authz.OperationsCreate); errors.Is(err, auth.ErrSessionUnavailable) {
		return time.Time{}, ErrForbidden
	} else if err != nil {
		return time.Time{}, err
	}
	return now, nil
}

// requireSoftware checks the authority to decide what may run on a Mac: every
// path that adds, defines, admits, approves or promotes a package.
func (a actor) requireSoftware(ctx context.Context, tx pgx.Tx) (time.Time, error) {
	return a.requireCapability(ctx, tx, authz.SoftwareManage)
}

// requireCapability checks a routine browser session, or an admitted agent
// grant, in this transaction. The route admits an agent under capability; also
// names further rights that the change needs.
func (a actor) requireCapability(ctx context.Context, tx pgx.Tx, capability authz.Capability, also ...authz.Capability) (time.Time, error) {
	now, err := storepkg.DatabaseNow(ctx, tx)
	if err != nil {
		return time.Time{}, err
	}
	if a.apply != nil {
		if err := a.apply.Require(ctx, tx, capability, authz.FleetRead); errors.Is(err, codeownership.ErrForbidden) {
			return time.Time{}, ErrForbidden
		} else if err != nil {
			return time.Time{}, err
		}
		return now, nil
	}
	if a.agent != nil {
		if err := auth.RequireAgentGrant(ctx, tx, *a.agent, capability, true, also...); errors.Is(err, auth.ErrSessionUnavailable) {
			return time.Time{}, ErrForbidden
		} else if err != nil {
			return time.Time{}, err
		}
		return now, nil
	}
	required := append([]authz.Capability{capability}, also...)
	fleetOnly := false
	for _, needed := range required {
		if needed == authz.SoftwareManage || needed == authz.ScriptsManage {
			fleetOnly = true
			break
		}
	}
	if fleetOnly {
		if err := auth.RequireFleetSessionCapabilities(ctx, tx, a.user, a.session, now, false, required...); errors.Is(err, auth.ErrSessionUnavailable) {
			return time.Time{}, ErrForbidden
		} else if err != nil {
			return time.Time{}, err
		}
		return now, nil
	}
	for _, needed := range required {
		if err := auth.RequireRoutineSessionCapability(ctx, tx, a.user, a.session, now, needed); errors.Is(err, auth.ErrSessionUnavailable) {
			return time.Time{}, ErrForbidden
		} else if err != nil {
			return time.Time{}, err
		}
	}
	return now, nil
}

// sessionRef is the browser session ID for a column that is NULL for an agent.
func (a actor) sessionRef() any {
	if a.agent != nil {
		return nil
	}
	return a.session
}

func (a actor) requireRead(ctx context.Context, tx pgx.Tx) (time.Time, error) {
	now, err := storepkg.DatabaseNow(ctx, tx)
	if err != nil {
		return time.Time{}, err
	}
	if a.agent != nil {
		if err := auth.RequireAgentGrant(ctx, tx, *a.agent, authz.FleetRead, false); errors.Is(err, auth.ErrSessionUnavailable) {
			return time.Time{}, ErrForbidden
		} else if err != nil {
			return time.Time{}, err
		}
		return now, nil
	}
	if err := auth.RequireSessionCapabilityRead(ctx, tx, a.user, a.session, now, authz.FleetRead); errors.Is(err, auth.ErrSessionUnavailable) {
		return time.Time{}, ErrForbidden
	} else if err != nil {
		return time.Time{}, err
	}
	return now, nil
}

func validText(value string) bool {
	return value != "" && len(value) <= 255 && utf8.ValidString(value) && strings.TrimSpace(value) == value &&
		!strings.ContainsFunc(value, func(r rune) bool { return r < 0x20 || r == 0x7f })
}

func (s *Service) append(ctx context.Context, tx pgx.Tx, fact audit.MDMPackageCatalogue) error {
	entry, err := audit.NewMDMPackageCatalogue(fact)
	if err != nil {
		return err
	}
	return s.appender.Append(ctx, tx, entry)
}

const itemColumns = `i.id, i.display_name, i.installer_identifier, i.publisher_team_id, i.target_bundle_identifier, i.target_version_field, i.created_at, i.retired_at,
 i.delivery_route, i.patcher_label, r.id, r.revision_number, r.target_version, r.package_sha256, r.minimum_macos, r.minimum_macos_source`

// Ordinary catalogue readers expose inventory targets, not files-only items.
const itemFrom = ` FROM (SELECT * FROM mdm_package_catalogue_items WHERE delivery_route <> 'definitions') i
 LEFT JOIN mdm_package_catalogue_revisions r ON r.id = i.active_revision_id AND r.item_id = i.id`

func scanItem(row pgx.Row) (Item, error) {
	var item Item
	var id uuid.UUID
	var activeID pgtype.UUID
	var number pgtype.Int8
	var version pgtype.Text
	var active RevisionRef
	var digest []byte
	if err := row.Scan(&id, &item.DisplayName, &item.InstallerIdentifier, &item.PublisherTeamID, &item.TargetBundleIdentifier, &item.TargetVersionField, &item.CreatedAt, &item.RetiredAt, &item.DeliveryRoute, &item.PatcherLabel, &activeID, &number, &version, &digest, &active.MinimumMacOS, &active.MinimumMacOSSource); err != nil {
		return Item{}, err
	}
	item.ID = id.String()
	if activeID.Valid {
		active.ID, active.Number = uuid.UUID(activeID.Bytes).String(), number.Int64
		active.TargetVersion, active.PackageSHA256 = version.String, hex.EncodeToString(digest)
		item.ActiveRevision = &active
	}
	return item, nil
}

// CreateItem adds a catalogue item for a publisher team the deployment
// trusts. Replaying the same item returns it with created false; any other
// item already holding the installer or bundle is ErrConflict.
func (s *Service) CreateItem(ctx context.Context, session auth.Session, input ItemInput) (Item, bool, error) {
	who, err := browserActor(session)
	if err != nil {
		return Item{}, false, err
	}
	if !validText(input.DisplayName) || !validText(input.InstallerIdentifier) || !validText(input.TargetBundleIdentifier) || !teamPattern.MatchString(input.PublisherTeamID) ||
		(input.TargetVersionField != flatpkg.ShortVersionField && input.TargetVersionField != flatpkg.BundleVersionField) {
		return Item{}, false, ErrInvalid
	}
	input.TargetVersionField = versionFieldFor(input.TargetBundleIdentifier, input.TargetVersionField)
	if !s.admissionEnabled() {
		return Item{}, false, ErrAdmissionUnavailable
	}
	if !s.currentPolicy(ctx).Teams[input.PublisherTeamID] {
		return Item{}, false, ErrInvalid
	}
	var item Item
	created := false
	err = storepkg.WithTx(ctx, s.pool, pgx.TxOptions{IsoLevel: pgx.Serializable}, func(tx pgx.Tx) error {
		now, err := who.requireSoftware(ctx, tx)
		if err != nil {
			return err
		}
		item, created, err = s.createItemTx(ctx, tx, who, now, input)
		return err
	})
	if err != nil {
		return Item{}, false, err
	}
	return item, created, nil
}

// versionFieldFor keeps the chosen inventory version field, except for App
// Auto-Patch. Its rollout knows the patcher by its build, so an entry that
// compared the short version would be approved and never sent.
func versionFieldFor(bundle, chosen string) string {
	if bundle == aaprelease.Pinned().BundleIdentifier {
		return flatpkg.BundleVersionField
	}
	return chosen
}

// A retired item holds neither identifier, so the same app can be added again.
func (s *Service) createItemTx(ctx context.Context, tx pgx.Tx, who actor, now time.Time, input ItemInput) (Item, bool, error) {
	rows, err := tx.Query(ctx, `SELECT `+itemColumns+itemFrom+` WHERE i.retired_at IS NULL AND (i.installer_identifier = $1 OR i.target_bundle_identifier = $2)`, input.InstallerIdentifier, input.TargetBundleIdentifier)
	if err != nil {
		return Item{}, false, err
	}
	existing, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (Item, error) { return scanItem(row) })
	if err != nil {
		return Item{}, false, err
	}
	if len(existing) > 0 {
		match := existing[0]
		if len(existing) == 1 && match.DisplayName == input.DisplayName && match.InstallerIdentifier == input.InstallerIdentifier && match.PublisherTeamID == input.PublisherTeamID &&
			match.TargetBundleIdentifier == input.TargetBundleIdentifier && match.TargetVersionField == input.TargetVersionField {
			return match, false, nil
		}
		return Item{}, false, ErrConflict
	}
	id := uuid.New()
	if _, err := tx.Exec(ctx, `INSERT INTO mdm_package_catalogue_items(id, display_name, installer_identifier, publisher_team_id, target_bundle_identifier, target_version_field, created_by_user_id, created_at)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`, id, input.DisplayName, input.InstallerIdentifier, input.PublisherTeamID, input.TargetBundleIdentifier, input.TargetVersionField, who.user, now); err != nil {
		return Item{}, false, mapUnique(err)
	}
	item := Item{ID: id.String(), DisplayName: input.DisplayName, InstallerIdentifier: input.InstallerIdentifier, PublisherTeamID: input.PublisherTeamID,
		TargetBundleIdentifier: input.TargetBundleIdentifier, TargetVersionField: input.TargetVersionField, CreatedAt: now, DeliveryRoute: RouteCommand}
	if err := auth.RecordAgentResource(ctx, tx, id.String()); err != nil {
		return Item{}, false, err
	}
	err = s.append(ctx, tx, audit.MDMPackageCatalogue{Event: audit.MDMPackageCatalogueItemCreated, Actor: who.user, Session: who.session, AgentCredential: who.token, Item: id,
		InstallerIdentifier: input.InstallerIdentifier, PublisherTeamID: input.PublisherTeamID, TargetBundleIdentifier: input.TargetBundleIdentifier, At: now})
	return item, true, err
}

func mapUnique(err error) error {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "23505" {
		return ErrConflict
	}
	return err
}

type itemTarget struct {
	installer string
	team      string
	target    flatpkg.Target
	retired   bool
	route     string
}

func loadLiveTarget(ctx context.Context, tx pgx.Tx, item uuid.UUID, lock bool) (itemTarget, error) {
	target, err := loadTarget(ctx, tx, item, lock)
	if err == nil && target.retired {
		return itemTarget{}, ErrConflict
	}
	return target, err
}

func loadTarget(ctx context.Context, tx pgx.Tx, item uuid.UUID, lock bool) (itemTarget, error) {
	query := `SELECT installer_identifier, publisher_team_id, target_bundle_identifier, target_version_field, retired_at IS NOT NULL, delivery_route
 FROM mdm_package_catalogue_items WHERE id = $1 AND delivery_route <> 'definitions'`
	if lock {
		query += ` FOR UPDATE`
	}
	var t itemTarget
	err := tx.QueryRow(ctx, query, item).Scan(&t.installer, &t.team, &t.target.BundleIdentifier, &t.target.VersionField, &t.retired, &t.route)
	if errors.Is(err, pgx.ErrNoRows) {
		return itemTarget{}, ErrNotFound
	}
	return t, err
}

// AdmitRevision streams body into private quarantine, verifies it, and on a
// positive verdict that matches the item publishes the exact bytes and
// records them as a revision. The same bytes for the same item return the
// existing revision with created false. declared, when set, must equal the
// SHA-256 of the received bytes. Authority is checked before any byte is
// read and again before the revision is recorded. declaredLength is the
// request's declared body length, or -1 when it is unknown.
func (s *Service) AdmitRevision(ctx context.Context, session auth.Session, itemID uuid.UUID, body io.Reader, declaredLength int64, declared *[sha256.Size]byte) (Revision, bool, error) {
	if body == nil {
		return Revision{}, false, ErrInvalid
	}
	who, target, now, err := s.beginAdmission(ctx, session, itemID, nil)
	if err != nil {
		return Revision{}, false, err
	}
	return s.admit(ctx, who, itemID, target, now, body, declaredLength, declared, admissionSource{}, "")
}

// beginAdmission checks fresh browser authority and reads the item's target
// before any byte is read.
func (s *Service) beginAdmission(ctx context.Context, session auth.Session, itemID uuid.UUID, curated *curatedAdmission) (actor, itemTarget, time.Time, error) {
	who, err := browserActor(session)
	if err != nil {
		return actor{}, itemTarget{}, time.Time{}, err
	}
	if itemID == uuid.Nil {
		return actor{}, itemTarget{}, time.Time{}, ErrInvalid
	}
	if !s.admissionEnabled() {
		return actor{}, itemTarget{}, time.Time{}, ErrAdmissionUnavailable
	}
	var target itemTarget
	var now time.Time
	if err := storepkg.WithTx(ctx, s.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		var err error
		if now, err = who.requireSoftware(ctx, tx); err != nil {
			return err
		}
		target, err = loadLiveTarget(ctx, tx, itemID, false)
		if err != nil || curated == nil {
			return err
		}
		curated.before, err = readCuratedState(ctx, tx, itemID)
		if err != nil || curated.before.title == "" {
			return err
		}
		return who.requireAdvancement(ctx, tx, now)
	}); err != nil {
		return actor{}, itemTarget{}, time.Time{}, err
	}
	return who, target, now, nil
}

type admissionSource struct {
	curated   *curatedAdmission
	directURL string
	archive   *archiveProvenance
}

// admit receives body into quarantine, verifies it and records the revision.
// A direct URL is recorded only when it names the verified version. Archive
// provenance is separate and never becomes a delivery URL. A non-empty
// expectedVersion must match the verified app version exactly.
func (s *Service) admit(ctx context.Context, who actor, itemID uuid.UUID, target itemTarget, now time.Time, body io.Reader, declaredLength int64, declared *[sha256.Size]byte, source admissionSource, expectedVersion string) (Revision, bool, error) {
	// A declared length above the bound is refused before a byte is read.
	if declaredLength > s.maxBytes {
		return Revision{}, false, s.refuse(ctx, who, itemID, "size", nil)
	}
	q, err := s.store.receive(body, s.maxBytes)
	if errors.Is(err, errTooLarge) {
		return Revision{}, false, s.refuse(ctx, who, itemID, "size", nil)
	}
	if err != nil {
		return Revision{}, false, err
	}
	defer q.discard()
	if declared != nil && *declared != q.digest {
		return Revision{}, false, s.refuse(ctx, who, itemID, "declared-digest", q.digest[:])
	}
	verdict, err := flatpkg.Verify(q.file, q.size, s.currentPolicy(ctx), target.target, now)
	if reason := flatpkg.ReasonOf(err); reason != "" {
		return Revision{}, false, s.refuse(ctx, who, itemID, reason, q.digest[:])
	} else if err != nil {
		return Revision{}, false, err
	}
	if verdict.InstallerIdentifier != target.installer {
		return Revision{}, false, s.refuse(ctx, who, itemID, "identity", q.digest[:])
	}
	if verdict.SignerTeamID != target.team {
		return Revision{}, false, s.refuse(ctx, who, itemID, "publisher", q.digest[:])
	}
	if expectedVersion != "" && verdict.TargetVersion != expectedVersion {
		return Revision{}, false, s.refuse(ctx, who, itemID, "target", q.digest[:])
	}
	var sourceURL, archiveOrigin *string
	var requestedURLDigest, archiveDigest []byte
	if source.archive != nil {
		archiveOrigin = &source.archive.downloadOrigin
		requestedURLDigest = source.archive.requestedURLDigest[:]
		archiveDigest = source.archive.archiveDigest[:]
	} else if source.directURL != "" && versionedSource(source.directURL, verdict) {
		sourceURL = &source.directURL
	}
	// The object is durable before any row can name it. A failure after this
	// point leaves at most an unreferenced verified object.
	if err := q.publish(); err != nil {
		return Revision{}, false, err
	}
	var revision Revision
	created := false
	err = storepkg.WithTx(ctx, s.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		current, recorded, err := who.lockAdmission(ctx, tx, itemID)
		if err != nil {
			return err
		}
		if current != target {
			return ErrConflict
		}
		finish := func() error {
			if who.scheduled != nil || source.curated == nil || source.curated.before.title == "" {
				return nil
			}
			return s.advanceCurated(ctx, tx, who, current, *source.curated, &revision, created, q.digest)
		}
		revision, err = readRevision(ctx, tx, itemID, "r.package_sha256 = $2", q.digest[:])
		if err == nil {
			if who.scheduled != nil || revision.PackageSize != q.size {
				return ErrConflict
			}
			return finish()
		}
		if !errors.Is(err, ErrNotFound) {
			return err
		}
		var number int64
		if err := tx.QueryRow(ctx, `SELECT COALESCE(MAX(revision_number), 0) + 1 FROM mdm_package_catalogue_revisions WHERE item_id = $1`, itemID).Scan(&number); err != nil {
			return err
		}
		id := uuid.New()
		if err := s.recordRevision(ctx, tx, who, recorded, itemID, id, number, q, verdict, sourceURL, archiveOrigin, requestedURLDigest, archiveDigest, nil); err != nil {
			return err
		}
		if err := auth.RecordAgentResource(ctx, tx, id.String()); err != nil {
			return err
		}
		created = true
		revision, err = readRevision(ctx, tx, itemID, "r.id = $2", id)
		if err != nil {
			return err
		}
		return finish()
	})
	if err != nil {
		return Revision{}, false, err
	}
	return revision, created, nil
}

// recordRevision stores one verified revision and its audit fact. A files-only
// revision has definitionFiles and no target version; any other has the reverse.
// The caller links the agent use: an item it created in the same transaction is
// already that use's one resource.
func (s *Service) recordRevision(ctx context.Context, tx pgx.Tx, who actor, recorded time.Time, itemID, id uuid.UUID, number int64, q *quarantine, verdict flatpkg.Verdict, sourceURL, archiveOrigin *string, requestedURLDigest, archiveDigest []byte, definitionFiles any) error {
	var minimum, minimumSource *string
	if verdict.DistributionMinimum != "" {
		source := "signed-distribution"
		minimum, minimumSource = &verdict.DistributionMinimum, &source
	}
	if _, err := tx.Exec(ctx, `INSERT INTO mdm_package_catalogue_revisions(id, item_id, revision_number, package_sha256, package_size, installer_version, target_version,
 signer_team_id, signer_common_name, signer_leaf_sha256, toc_checksum, verification_policy_version, verifier_version, verified_at, admitted_by_user_id, admitted_at, source_url,
 archive_download_origin, archive_requested_url_sha256, archive_sha256, minimum_macos, minimum_macos_source, definition_files, target_short_version)
VALUES ($1,$2,$3,$4,$5,$6,NULLIF($7::text,''),$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22,$23,NULLIF($24::text,''))`,
		id, itemID, number, q.digest[:], q.size, verdict.InstallerVersion, verdict.TargetVersion, verdict.SignerTeamID, truncate(verdict.SignerCommonName),
		verdict.SignerLeafSHA256[:], verdict.TOCChecksum, verdict.PolicyVersion, verdict.VerifierVersion, verdict.VerifiedAt, who.user, recorded, sourceURL,
		archiveOrigin, requestedURLDigest, archiveDigest, minimum, minimumSource, definitionFiles, verdict.TargetShortVersion); err != nil {
		return mapUnique(err)
	}
	if who.scheduled != nil {
		return s.recordScheduledStage(ctx, tx, *who.scheduled, recorded, id, q.digest[:], "")
	}
	return s.append(ctx, tx, audit.MDMPackageCatalogue{Event: audit.MDMPackageCatalogueRevisionAdmitted, Actor: who.user, Session: who.session, AgentCredential: who.token, Item: itemID,
		Revision: id, RevisionNumber: number, PackageSHA256: q.digest[:], PackageSize: q.size, At: recorded})
}

func truncate(value string) string {
	for len(value) > 255 {
		_, size := utf8.DecodeLastRuneInString(value)
		value = value[:len(value)-size]
	}
	return value
}

// refuse records a refused upload and returns its RefusedError.
func (s *Service) refuse(ctx context.Context, who actor, item uuid.UUID, reason string, digest []byte) error {
	if who.scheduled != nil {
		// The worker records a single scheduled outcome, not a browser upload.
		return RefusedError{Reason: reason}
	}
	err := storepkg.WithTx(ctx, s.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		now, err := who.requireSoftware(ctx, tx)
		if err != nil {
			return err
		}
		return s.append(ctx, tx, audit.MDMPackageCatalogue{Event: audit.MDMPackageCatalogueRevisionRefused, Actor: who.user, Session: who.session, AgentCredential: who.token, Item: item, Reason: reason,
			PackageSHA256: digest, At: now})
	})
	if err != nil {
		return err
	}
	return RefusedError{Reason: reason}
}

const revisionColumns = `r.id, r.item_id, r.revision_number, r.package_sha256, r.package_size, r.installer_version, r.target_version, r.signer_team_id, r.signer_common_name,
 r.signer_leaf_sha256, r.toc_checksum, r.verification_policy_version, r.verifier_version, r.verified_at, r.admitted_by_user_id, r.admitted_at,
 r.approved_by_user_id, r.approved_at, i.active_revision_id IS NOT DISTINCT FROM r.id, r.source_url,
 r.archive_download_origin, r.archive_requested_url_sha256, r.archive_sha256, r.retired_at, r.minimum_macos, r.minimum_macos_source`

func scanRevision(row pgx.Row) (Revision, error) {
	var out Revision
	var id, item, admittedBy uuid.UUID
	var digest, leaf, requestedURLDigest, archiveDigest []byte
	var archiveOrigin *string
	var approvedBy pgtype.UUID
	var approvedAt pgtype.Timestamptz
	if err := row.Scan(&id, &item, &out.Number, &digest, &out.PackageSize, &out.InstallerVersion, &out.TargetVersion, &out.Signer.TeamID, &out.Signer.CommonName,
		&leaf, &out.Verification.TOCChecksum, &out.Verification.PolicyVersion, &out.Verification.VerifierVersion, &out.Verification.VerifiedAt, &admittedBy, &out.AdmittedAt,
		&approvedBy, &approvedAt, &out.Active, &out.SourceURL, &archiveOrigin, &requestedURLDigest, &archiveDigest, &out.RetiredAt, &out.MinimumMacOS, &out.MinimumMacOSSource); err != nil {
		return Revision{}, err
	}
	out.ID, out.ItemID, out.AdmittedByUserID = id.String(), item.String(), admittedBy.String()
	out.PackageSHA256, out.Signer.LeafSHA256 = hex.EncodeToString(digest), hex.EncodeToString(leaf)
	if archiveOrigin != nil {
		out.ArchiveSource = &ArchiveSource{DownloadOrigin: *archiveOrigin, RequestedURLSHA256: hex.EncodeToString(requestedURLDigest), ArchiveSHA256: hex.EncodeToString(archiveDigest)}
	}
	out.Verification.Revocation, out.Verification.SigningTime = "not-checked", "not-asserted"
	if approvedBy.Valid && approvedAt.Valid {
		out.Approval = &Approval{At: approvedAt.Time, ByUserID: uuid.UUID(approvedBy.Bytes).String()}
	}
	return out, nil
}

func readRevision(ctx context.Context, tx pgx.Tx, item uuid.UUID, predicate string, value any) (Revision, error) {
	revision, err := scanRevision(tx.QueryRow(ctx, `SELECT `+revisionColumns+` FROM mdm_package_catalogue_revisions r JOIN mdm_package_catalogue_items i ON i.id = r.item_id
 WHERE r.item_id = $1 AND i.delivery_route <> 'definitions' AND `+predicate, item, value))
	if errors.Is(err, pgx.ErrNoRows) {
		return Revision{}, ErrNotFound
	}
	return revision, err
}

// ApproveRevision records the one approval of the named revision. The request
// names its exact digest; a different digest is ErrConflict. Approving an
// already approved revision returns it unchanged.
func (s *Service) ApproveRevision(ctx context.Context, session auth.Session, itemID, revisionID uuid.UUID, digest [sha256.Size]byte) (Revision, error) {
	who, err := browserActor(session)
	if err != nil {
		return Revision{}, err
	}
	if itemID == uuid.Nil || revisionID == uuid.Nil {
		return Revision{}, ErrInvalid
	}
	var revision Revision
	err = storepkg.WithTx(ctx, s.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		now, err := who.requireSoftware(ctx, tx)
		if err != nil {
			return err
		}
		if _, err := loadLiveTarget(ctx, tx, itemID, true); err != nil {
			return err
		}
		if revision, err = readRevision(ctx, tx, itemID, "r.id = $2", revisionID); err != nil {
			return err
		}
		if revision.RetiredAt != nil || revision.PackageSHA256 != hex.EncodeToString(digest[:]) {
			return ErrConflict
		}
		if revision.Approval != nil {
			return nil
		}
		if err := auth.RecordAgentResource(ctx, tx, revisionID.String()); err != nil {
			return err
		}
		if err := s.approveLocked(ctx, tx, who, now, itemID, revisionID, digest); err != nil {
			return err
		}
		revision, err = readRevision(ctx, tx, itemID, "r.id = $2", revisionID)
		return err
	})
	if err != nil {
		return Revision{}, err
	}
	return revision, nil
}

// The caller locks the live item, checks the revision and digest, and links
// one agent resource per operation even when admission includes both steps.
func (s *Service) approveLocked(ctx context.Context, tx pgx.Tx, who actor, now time.Time, itemID, revisionID uuid.UUID, digest [sha256.Size]byte) error {
	if _, err := tx.Exec(ctx, `UPDATE mdm_package_catalogue_revisions SET approved_by_user_id = $3, approved_at = $4 WHERE id = $2 AND item_id = $1`, itemID, revisionID, who.user, now); err != nil {
		return err
	}
	return s.append(ctx, tx, audit.MDMPackageCatalogue{Event: audit.MDMPackageCatalogueRevisionApproved, Actor: who.user, Session: who.session, AgentCredential: who.token, Item: itemID,
		Revision: revisionID, PackageSHA256: digest[:], At: now})
}

func (s *Service) promoteLocked(ctx context.Context, tx pgx.Tx, who actor, now time.Time, itemID, revisionID uuid.UUID, digest [sha256.Size]byte, previous pgtype.UUID) error {
	if _, err := tx.Exec(ctx, `UPDATE mdm_package_catalogue_items SET active_revision_id = $2 WHERE id = $1`, itemID, revisionID); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO mdm_package_catalogue_promotions(id, item_id, revision_id, previous_revision_id, promoted_by_user_id, promoted_at) VALUES ($1,$2,$3,$4,$5,$6)`,
		uuid.New(), itemID, revisionID, previous, who.user, now); err != nil {
		return err
	}
	fact := audit.MDMPackageCatalogue{Event: audit.MDMPackageCatalogueRevisionPromoted, Actor: who.user, Session: who.session, AgentCredential: who.token, Item: itemID, Revision: revisionID, PackageSHA256: digest[:], At: now}
	if previous.Valid {
		fact.PreviousRevision = previous.Bytes
	}
	if err := s.append(ctx, tx, fact); err != nil {
		return err
	}
	return cataloguewake.Signal(ctx, tx)
}

// PromoteRevision makes the named approved revision the item's active
// revision in one transaction and records the promotion. Promoting the
// active revision again returns the item unchanged.
func (s *Service) PromoteRevision(ctx context.Context, session auth.Session, itemID, revisionID uuid.UUID, digest [sha256.Size]byte) (Item, error) {
	who, err := browserActor(session)
	if err != nil {
		return Item{}, err
	}
	if itemID == uuid.Nil || revisionID == uuid.Nil {
		return Item{}, ErrInvalid
	}
	var item Item
	err = storepkg.WithTx(ctx, s.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		now, err := who.requireSoftware(ctx, tx)
		if err != nil {
			return err
		}
		if _, err := loadLiveTarget(ctx, tx, itemID, true); err != nil {
			return err
		}
		revision, err := readRevision(ctx, tx, itemID, "r.id = $2", revisionID)
		if err != nil {
			return err
		}
		if revision.RetiredAt != nil || revision.PackageSHA256 != hex.EncodeToString(digest[:]) || revision.Approval == nil {
			return ErrConflict
		}
		if !revision.Active {
			var previous pgtype.UUID
			if err := tx.QueryRow(ctx, `SELECT active_revision_id FROM mdm_package_catalogue_items WHERE id = $1`, itemID).Scan(&previous); err != nil {
				return err
			}
			if err := auth.RecordAgentResource(ctx, tx, revisionID.String()); err != nil {
				return err
			}
			if err := s.promoteLocked(ctx, tx, who, now, itemID, revisionID, digest, previous); err != nil {
				return err
			}
		}
		item, err = scanItem(tx.QueryRow(ctx, `SELECT `+itemColumns+itemFrom+` WHERE i.id = $1`, itemID))
		return err
	})
	if err != nil {
		return Item{}, err
	}
	return item, nil
}

func (s *Service) admission(ctx context.Context) Admission {
	out := Admission{State: "unavailable", PublisherTeams: []string{}}
	if s.admissionEnabled() {
		out.State, out.MaxPackageBytes = "available", s.maxBytes
		for team := range s.currentPolicy(ctx).Teams {
			out.PublisherTeams = append(out.PublisherTeams, team)
		}
		slices.Sort(out.PublisherTeams)
	}
	return out
}

// ReadCatalogue lists items by display name, at most the published pageItems.
func (s *Service) ReadCatalogue(ctx context.Context, session auth.Session) (Catalogue, error) {
	return s.SearchCatalogue(ctx, session, "")
}

// SearchCatalogue applies a literal, case-insensitive match on visible item
// fields before the same bounded read used for browsing.
func (s *Service) SearchCatalogue(ctx context.Context, session auth.Session, search string) (Catalogue, error) {
	who, err := packageActor(session)
	if err != nil {
		return Catalogue{}, err
	}
	if search != "" {
		limits, err := adminapi.LimitsV1()
		if err != nil {
			return Catalogue{}, err
		}
		if uint64(len(search)) > limits.CursorUTF8Bytes || !utf8.ValidString(search) || strings.ContainsRune(search, '\x00') {
			return Catalogue{}, ErrInvalid
		}
		search = strings.TrimSpace(search)
	}
	pageItems, err := pageBound()
	if err != nil {
		return Catalogue{}, err
	}
	shipped, err := titles.Shipped()
	if err != nil {
		return Catalogue{}, err
	}
	// The closed API schema carries no archive source; the console reads none yet.
	listed := make([]titles.Title, len(shipped))
	for i, title := range shipped {
		title.Archive = nil
		listed[i] = title
	}
	out := Catalogue{Admission: s.admission(ctx), Items: []Item{}, CuratedTitles: listed}
	err = storepkg.WithTx(ctx, s.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		_, sc, err := who.resolveScope(ctx, tx, session, opCatalogueList, authz.FleetRead, auth.LockNone)
		if err != nil {
			return err
		}
		var rows pgx.Rows
		if sc.restricted {
			out.CuratedTitles = []titles.Title{}
			rows, err = tx.Query(ctx, `WITH `+visibleEnrolmentsCTE("$3", "$4", "$5")+`
SELECT `+itemColumns+itemFrom+` AND `+visibleRevisionSQL()+`
 WHERE i.retired_at IS NULL
   AND `+visibleItemSQL()+`
   AND ($2::text = ''
     OR strpos(lower(i.display_name), lower($2)) > 0
     OR strpos(lower(i.installer_identifier), lower($2)) > 0
     OR strpos(lower(i.target_bundle_identifier), lower($2)) > 0
     OR strpos(i.id::text, lower($2)) > 0)
 ORDER BY i.display_name, i.id LIMIT $1`, pageItems+1, search, sc.actor.Principal.UserID, sc.qualified, sc.tokenGroupsArg())
		} else {
			rows, err = tx.Query(ctx, `SELECT `+itemColumns+itemFrom+`
 WHERE $2::text = ''
    OR strpos(lower(i.display_name), lower($2)) > 0
    OR strpos(lower(i.installer_identifier), lower($2)) > 0
    OR strpos(lower(i.target_bundle_identifier), lower($2)) > 0
    OR strpos(i.id::text, lower($2)) > 0
 ORDER BY i.display_name, i.id LIMIT $1`, pageItems+1, search)
		}
		if err != nil {
			return err
		}
		items, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (Item, error) { return scanItem(row) })
		if err != nil {
			return err
		}
		if len(items) > pageItems {
			items, out.Truncated = items[:pageItems], true
		}
		out.Items = append(out.Items, items...)
		return nil
	})
	if err != nil {
		return Catalogue{}, err
	}
	return out, nil
}

// ReadItem returns one item with its revisions newest first, starting below
// revision number before when it is set, at most pageItems at a time.
func (s *Service) ReadItem(ctx context.Context, session auth.Session, itemID uuid.UUID, before *int64) (ItemDetail, error) {
	who, err := packageActor(session)
	if err != nil {
		return ItemDetail{}, err
	}
	if itemID == uuid.Nil || (before != nil && *before < 1) {
		return ItemDetail{}, ErrInvalid
	}
	pageItems, err := pageBound()
	if err != nil {
		return ItemDetail{}, err
	}
	out := ItemDetail{Revisions: []Revision{}, Promotions: []Promotion{}}
	err = storepkg.WithTx(ctx, s.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		_, sc, err := who.resolveScope(ctx, tx, session, opCatalogueItem, authz.FleetRead, auth.LockNone)
		if err != nil {
			return err
		}
		if sc.restricted {
			visible, err := itemVisibleToScope(ctx, tx, sc, itemID)
			if err != nil {
				return err
			}
			if !visible {
				return ErrNotFound
			}
		}
		var row pgx.Row
		if sc.restricted {
			row = tx.QueryRow(ctx, `WITH `+visibleEnrolmentsCTE("$2", "$3", "$4")+`
SELECT `+itemColumns+itemFrom+` AND `+visibleRevisionSQL()+` WHERE i.id = $1`, itemID, sc.actor.Principal.UserID, sc.qualified, sc.tokenGroupsArg())
		} else {
			row = tx.QueryRow(ctx, `SELECT `+itemColumns+itemFrom+` WHERE i.id = $1`, itemID)
		}
		item, err := scanItem(row)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		out.Item = item
		out.Presentation, err = readPresentation(ctx, tx, itemID)
		if err != nil {
			return err
		}
		out.Scripts, err = readItemScripts(ctx, tx, itemID)
		if err != nil {
			return err
		}
		bound := int64(1)<<31 - 1
		if before != nil {
			bound = *before
		}
		var rows pgx.Rows
		if sc.restricted {
			rows, err = tx.Query(ctx, `WITH `+visibleEnrolmentsCTE("$4", "$5", "$6")+`
SELECT `+revisionColumns+` FROM mdm_package_catalogue_revisions r JOIN mdm_package_catalogue_items i ON i.id = r.item_id
 WHERE r.item_id = $1 AND r.revision_number < $2
   AND `+visibleRevisionSQL()+`
 ORDER BY r.revision_number DESC LIMIT $3`, itemID, bound, pageItems+1, sc.actor.Principal.UserID, sc.qualified, sc.tokenGroupsArg())
		} else {
			rows, err = tx.Query(ctx, `SELECT `+revisionColumns+` FROM mdm_package_catalogue_revisions r JOIN mdm_package_catalogue_items i ON i.id = r.item_id
 WHERE r.item_id = $1 AND r.revision_number < $2 ORDER BY r.revision_number DESC LIMIT $3`, itemID, bound, pageItems+1)
		}
		if err != nil {
			return err
		}
		revisions, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (Revision, error) { return scanRevision(row) })
		if err != nil {
			return err
		}
		if len(revisions) > pageItems {
			revisions = revisions[:pageItems]
			next := revisions[len(revisions)-1].Number
			out.NextRevisionsBefore = &next
		}
		out.Revisions = append(out.Revisions, revisions...)
		if sc.restricted {
			visibleRevIDs := make(map[string]bool, len(out.Revisions))
			for _, rev := range out.Revisions {
				visibleRevIDs[rev.ID] = true
			}
			rows, err = tx.Query(ctx, `WITH `+visibleEnrolmentsCTE("$3", "$4", "$5")+`
SELECT p.revision_id, p.previous_revision_id, p.promoted_at, p.promoted_by_user_id
 FROM mdm_package_catalogue_promotions p
 JOIN mdm_package_catalogue_items i ON i.id = p.item_id
 JOIN mdm_package_catalogue_revisions r ON r.item_id = p.item_id AND r.id = p.revision_id
  AND r.approved_at IS NOT NULL AND r.retired_at IS NULL
 WHERE p.item_id = $1 AND `+visibleRevisionSQL()+`
 ORDER BY p.promoted_at DESC, p.id DESC LIMIT $2`, itemID, pageItems+1, sc.actor.Principal.UserID, sc.qualified, sc.tokenGroupsArg())
			if err != nil {
				return err
			}
			promotions, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (Promotion, error) {
				var p Promotion
				var revision, by uuid.UUID
				var previous pgtype.UUID
				if err := row.Scan(&revision, &previous, &p.PromotedAt, &by); err != nil {
					return Promotion{}, err
				}
				p.RevisionID, p.PromotedByUserID = revision.String(), by.String()
				if previous.Valid {
					value := uuid.UUID(previous.Bytes).String()
					if visibleRevIDs[value] {
						p.PreviousRevisionID = &value
					}
				}
				return p, nil
			})
			if err != nil {
				return err
			}
			if len(promotions) > pageItems {
				promotions, out.PromotionsTruncated = promotions[:pageItems], true
			}
			out.Promotions = append(out.Promotions, promotions...)
			return nil
		}
		rows, err = tx.Query(ctx, `SELECT revision_id, previous_revision_id, promoted_at, promoted_by_user_id FROM mdm_package_catalogue_promotions
 WHERE item_id = $1 ORDER BY promoted_at DESC, id DESC LIMIT $2`, itemID, pageItems+1)
		if err != nil {
			return err
		}
		promotions, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (Promotion, error) {
			var p Promotion
			var revision, by uuid.UUID
			var previous pgtype.UUID
			if err := row.Scan(&revision, &previous, &p.PromotedAt, &by); err != nil {
				return Promotion{}, err
			}
			p.RevisionID, p.PromotedByUserID = revision.String(), by.String()
			if previous.Valid {
				value := uuid.UUID(previous.Bytes).String()
				p.PreviousRevisionID = &value
			}
			return p, nil
		})
		if err != nil {
			return err
		}
		if len(promotions) > pageItems {
			promotions, out.PromotionsTruncated = promotions[:pageItems], true
		}
		out.Promotions = append(out.Promotions, promotions...)
		return nil
	})
	if err != nil {
		return ItemDetail{}, err
	}
	return out, nil
}

// OpenRevision returns the exact stored bytes of one revision for an
// authorised reader, after checking them against the recorded digest.
func (s *Service) OpenRevision(ctx context.Context, session auth.Session, itemID, revisionID uuid.UUID) (Download, error) {
	who, err := browserActor(session)
	if err != nil {
		return Download{}, err
	}
	if itemID == uuid.Nil || revisionID == uuid.Nil {
		return Download{}, ErrInvalid
	}
	var revision Revision
	err = storepkg.WithTx(ctx, s.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		if _, err := who.requireRead(ctx, tx); err != nil {
			return err
		}
		var err error
		revision, err = readRevision(ctx, tx, itemID, "r.id = $2", revisionID)
		return err
	})
	if err != nil {
		return Download{}, err
	}
	if s.store == nil {
		return Download{}, ErrObjectUnavailable
	}
	var digest [sha256.Size]byte
	raw, err := hex.DecodeString(revision.PackageSHA256)
	if err != nil || len(raw) != sha256.Size {
		return Download{}, ErrObjectUnavailable
	}
	copy(digest[:], raw)
	file, err := s.openRevisionObject(ctx, itemID, revisionID, digest, revision.PackageSize)
	if err != nil {
		return Download{}, err
	}
	return Download{Body: file, Size: revision.PackageSize, SHA256: digest}, nil
}

// pageBound is the published owner-read page size.
func pageBound() (int, error) {
	limits, err := adminapi.LimitsV1()
	if err != nil {
		return 0, err
	}
	if limits.PageItems == 0 || limits.PageItems > 1000 {
		return 0, ErrInvalid
	}
	return int(limits.PageItems), nil
}

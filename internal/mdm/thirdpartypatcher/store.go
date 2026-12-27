package thirdpartypatcher

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/runtimesettings"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

// A draft is profile authoring, like every other profile editor. Publishing
// chooses what the whole assigned fleet may be given, so it needs the capability
// that changes instance settings. Browser writes take the routine session
// check. Only publication can also use a rechecked Owner agent grant.
const (
	ReadCapability    = authz.OperationsRead
	SaveCapability    = authz.OperationsCreate
	PublishCapability = authz.GovernanceMutate
)

// The service errors.
var (
	ErrInvalid   = errors.New("third-party patcher settings are invalid")
	ErrForbidden = errors.New("third-party patcher authority is unavailable")
	ErrNotFound  = errors.New("third-party patcher revision is unavailable")
	ErrConflict  = errors.New("third-party patcher profile changed")
	// ErrPreviewChanged means this server now renders the revision differently
	// from the preview the caller read.
	ErrPreviewChanged = errors.New("third-party patcher preview changed")
	ErrUnavailable    = errors.New("third-party patcher store is unavailable")
)

// IssuesError is a refused save or publication with the findings that refused it.
type IssuesError struct{ Issues []Issue }

func (e *IssuesError) Error() string { return "third-party patcher settings cannot be used" }

// Unwrap makes every refusal an invalid document.
func (e *IssuesError) Unwrap() error { return ErrInvalid }

// Service reads, saves and publishes profile revisions. Both histories are
// append-only.
type Service struct {
	pool         *pgxpool.Pool
	catalogue    *Catalogue
	limits       Limits
	organisation func(context.Context) (runtimesettings.Organisation, error)
}

// NewService returns a service over the embedded catalogue and limits.
// organisation prefills the support contact of a new profile; nil leaves it
// empty.
func NewService(pool *pgxpool.Pool, organisation func(context.Context) (runtimesettings.Organisation, error)) (*Service, error) {
	if pool == nil {
		return nil, ErrUnavailable
	}
	catalogue, err := NewCatalogue()
	if err != nil {
		return nil, err
	}
	limits, err := LoadLimits()
	if err != nil {
		return nil, err
	}
	return &Service{pool: pool, catalogue: catalogue, limits: limits, organisation: organisation}, nil
}

// SettingsBytes bounds a request document.
func (s *Service) SettingsBytes() int { return s.limits.SettingsBytes }

// RevisionSummary is one saved revision without its content.
type RevisionSummary struct {
	Revision int64     `json:"revision"`
	Release  string    `json:"release"`
	SavedAt  time.Time `json:"savedAt"`
	SavedBy  string    `json:"savedBy"`
}

// Publication is one published revision. The digests are of the stored profile
// bytes; an empty one means that payload was not included.
type Publication struct {
	Publication         int64     `json:"publication"`
	Revision            int64     `json:"revision"`
	Release             string    `json:"release"`
	PublishedAt         time.Time `json:"publishedAt"`
	PublishedBy         string    `json:"publishedBy"`
	PreferencesSHA256   string    `json:"preferencesSha256"`
	NotificationsSHA256 string    `json:"notificationsSha256"`
	AccessSHA256        string    `json:"accessSha256"`
}

// KeyView is one upstream key and how it is treated.
type KeyView struct {
	Key             string          `json:"key"`
	Disposition     Disposition     `json:"disposition"`
	Reason          string          `json:"reason"`
	Type            string          `json:"type"`
	ManifestDefault json.RawMessage `json:"manifestDefault"`
	SourceDefault   string          `json:"sourceDefault"`
}

// ReleaseView is one selectable release.
type ReleaseView struct {
	Tag           string    `json:"tag"`
	Revision      string    `json:"revision"`
	PackageSHA256 string    `json:"packageSha256"`
	Controls      []Control `json:"controls"`
	Keys          []KeyView `json:"keys"`
	Preset        Settings  `json:"preset"`
}

// View is the page's whole state.
type View struct {
	Groups               []Group           `json:"groups"`
	Releases             []ReleaseView     `json:"releases"`
	DefaultRelease       string            `json:"defaultRelease"`
	MaximumTitles        int               `json:"maximumTitles"`
	Revisions            []RevisionSummary `json:"revisions"`
	RevisionsTruncated   bool              `json:"revisionsTruncated"`
	Publications         []Publication     `json:"publications"`
	SaveAvailable        bool              `json:"saveAvailable"`
	PublicationAvailable bool              `json:"publicationAvailable"`
}

// Preview is what settings would deliver and what must be known first.
type Preview struct {
	Release  string    `json:"release"`
	Settings *Settings `json:"settings"`
	Issues   []Issue   `json:"issues"`
	Rendered *Rendered `json:"rendered"`
}

// Revision is one saved revision with its preview.
type Revision struct {
	RevisionSummary
	Preview Preview `json:"preview"`
}

func (s *Service) ready(ctx context.Context) bool {
	return s != nil && s.pool != nil && s.catalogue != nil && ctx != nil
}

// preview canonicalises and renders. A document that cannot be saved has issues
// and nothing rendered.
func (s *Service) preview(tag string, settings Settings) (Preview, error) {
	release, found := s.catalogue.Release(tag)
	if !found {
		return Preview{Release: tag, Issues: []Issue{{Code: "unsupported-release", Severity: SeverityInvalid, Field: "release", Message: "This server has no reviewed catalogue for that release."}}}, nil
	}
	canonical, issues := Canonicalise(release, settings, s.limits)
	if len(issues) != 0 {
		return Preview{Release: tag, Issues: issues}, nil
	}
	rendered, err := Render(release, canonical, s.limits)
	if err != nil {
		return Preview{}, err
	}
	return Preview{Release: tag, Settings: &canonical, Issues: Review(release, canonical), Rendered: &rendered}, nil
}

// Preview renders settings without saving them.
func (s *Service) Preview(ctx context.Context, session auth.Session, tag string, settings Settings) (Preview, error) {
	if !s.ready(ctx) {
		return Preview{}, ErrUnavailable
	}
	if err := s.read(ctx, session, func(pgx.Tx, time.Time) error { return nil }); err != nil {
		return Preview{}, err
	}
	return s.preview(tag, settings)
}

func (s *Service) read(ctx context.Context, session auth.Session, work func(pgx.Tx, time.Time) error) error {
	return s.readAs(ctx, session, ReadCapability, work)
}

func (s *Service) readAs(ctx context.Context, session auth.Session, capability authz.Capability, work func(pgx.Tx, time.Time) error) error {
	err := store.WithTx(ctx, s.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return ErrUnavailable
		}
		if err := auth.RequireActorCapabilityRead(ctx, tx, session, now, capability); err != nil {
			if errors.Is(err, auth.ErrSessionUnavailable) {
				return ErrForbidden
			}
			return ErrUnavailable
		}
		return work(tx, now)
	})
	return known(err)
}

func known(err error) error {
	if err == nil {
		return nil
	}
	var issues *IssuesError
	if errors.As(err, &issues) {
		return issues
	}
	for _, candidate := range []error{ErrForbidden, ErrNotFound, ErrConflict, ErrPreviewChanged, ErrInvalid} {
		if errors.Is(err, candidate) {
			return candidate
		}
	}
	return ErrUnavailable
}

// Dotted releases belong to the editor even after their catalogue is retired.
// A publication must match its saved release as well as its revision number:
// the foreign key alone only checks the number. Apply these predicates before
// ordering or limiting history, but never when allocating shared ordinals.
const editorRelease = `catalogue_release COLLATE "C" ~ '^[0-9]+([.][0-9]+){1,3}$'`
const editorPublications = ` FROM third_party_patcher_profile_publications
	JOIN third_party_patcher_profile_revisions USING (revision, catalogue_release)
	WHERE ` + editorRelease

// View reads the page's state.
func (s *Service) View(ctx context.Context, session auth.Session) (View, error) {
	if !s.ready(ctx) {
		return View{}, ErrUnavailable
	}
	view := View{Groups: Groups, DefaultRelease: DefaultRelease, MaximumTitles: s.limits.Titles, Releases: []ReleaseView{}, Revisions: []RevisionSummary{}, Publications: []Publication{}}
	err := s.read(ctx, session, func(tx pgx.Tx, _ time.Time) error {
		rows, err := tx.Query(ctx, `SELECT revision, catalogue_release, saved_at, saved_by_user_id FROM third_party_patcher_profile_revisions WHERE `+editorRelease+` ORDER BY revision DESC LIMIT $1`, s.limits.RevisionItems+1)
		if err != nil {
			return ErrUnavailable
		}
		if view.Revisions, err = pgx.CollectRows(rows, scanSummary); err != nil {
			return ErrUnavailable
		}
		if view.RevisionsTruncated = len(view.Revisions) > s.limits.RevisionItems; view.RevisionsTruncated {
			view.Revisions = view.Revisions[:s.limits.RevisionItems]
		}
		rows, err = tx.Query(ctx, publicationSelect+` ORDER BY publication DESC LIMIT $1`, s.limits.RevisionItems)
		if err != nil {
			return ErrUnavailable
		}
		if view.Publications, err = pgx.CollectRows(rows, scanPublication); err != nil {
			return ErrUnavailable
		}
		return nil
	})
	if err != nil {
		return View{}, err
	}
	if view.SaveAvailable, view.PublicationAvailable, err = s.available(ctx, session); err != nil {
		return View{}, err
	}
	contact := s.contact(ctx)
	for _, release := range s.catalogue.Releases() {
		view.Releases = append(view.Releases, releaseView(release, contact))
	}
	return view, nil
}

// contact is the organisation's own support contact for the controls that show
// one. A value the control does not accept, or that could not be read, is left
// for the administrator.
func (s *Service) contact(ctx context.Context) map[string]string {
	if s.organisation == nil {
		return nil
	}
	organisation, err := s.organisation(ctx)
	if err != nil {
		return nil
	}
	contact := map[string]string{
		"CompanyName": organisation.DisplayName, "SupportTeamName": organisation.HelpDeskName, "SupportTeamEmail": organisation.SupportEmail,
		"SupportTeamPhone": organisation.SupportPhone, "SupportTeamWebsite": organisation.SupportLink,
	}
	for key, value := range contact {
		if value == "" || checkValue(controlByKey[key], value, s.limits) != "" {
			delete(contact, key)
		}
	}
	return contact
}

func releaseView(release *Release, contact map[string]string) ReleaseView {
	view := ReleaseView{Tag: release.Tag, Revision: release.Revision, Controls: Controls(release), Keys: make([]KeyView, 0, len(release.Keys)), Preset: Preset(release)}
	if release.Package != nil {
		view.PackageSHA256 = release.Package.SHA256
	}
	for index := range view.Controls {
		if value := contact[view.Controls[index].Key]; value != "" {
			view.Controls[index].Preset = value
			if _, applicable := view.Preset.Values[view.Controls[index].Key]; applicable {
				view.Preset.Values[view.Controls[index].Key] = value
			}
		}
		if view.Controls[index].Choices == nil {
			view.Controls[index].Choices = []Choice{}
		}
		if view.Controls[index].When == nil {
			view.Controls[index].When = []Condition{}
		}
	}
	for _, key := range release.Keys {
		mapping, mapped := MapKey(key.Name)
		if !mapped {
			mapping = Mapping{Disposition: DispositionExcluded, Reason: "Not reviewed for this release."}
		}
		item := KeyView{Key: key.Name, Disposition: mapping.Disposition, Reason: mapping.Reason, Type: key.Type, ManifestDefault: key.ManifestDefault, SourceDefault: key.SourceDefault}
		if item.ManifestDefault == nil {
			item.ManifestDefault = json.RawMessage("null")
		}
		view.Keys = append(view.Keys, item)
	}
	return view
}

func scanSummary(row pgx.CollectableRow) (RevisionSummary, error) {
	var summary RevisionSummary
	var savedBy uuid.UUID
	if err := row.Scan(&summary.Revision, &summary.Release, &summary.SavedAt, &savedBy); err != nil {
		return RevisionSummary{}, err
	}
	summary.SavedAt, summary.SavedBy = summary.SavedAt.UTC(), savedBy.String()
	return summary, nil
}

const publicationSelect = `SELECT publication, revision, catalogue_release, published_at, published_by_user_id,
	encode(sha256(preferences_profile), 'hex'),
	COALESCE(encode(sha256(notifications_profile), 'hex'), ''),
	COALESCE(encode(sha256(access_profile), 'hex'), '')` + editorPublications

func scanPublication(row pgx.CollectableRow) (Publication, error) {
	var publication Publication
	var publishedBy uuid.UUID
	if err := row.Scan(&publication.Publication, &publication.Revision, &publication.Release, &publication.PublishedAt, &publishedBy, &publication.PreferencesSHA256, &publication.NotificationsSHA256, &publication.AccessSHA256); err != nil {
		return Publication{}, err
	}
	publication.PublishedAt, publication.PublishedBy = publication.PublishedAt.UTC(), publishedBy.String()
	return publication, nil
}

// Revision reads one saved revision with its preview.
func (s *Service) Revision(ctx context.Context, session auth.Session, revision int64) (Revision, error) {
	if !s.ready(ctx) {
		return Revision{}, ErrUnavailable
	}
	var result Revision
	err := s.read(ctx, session, func(tx pgx.Tx, _ time.Time) error {
		summary, settings, err := s.load(ctx, tx, revision)
		if err != nil {
			return err
		}
		result.RevisionSummary = summary
		if result.Preview, err = s.preview(summary.Release, settings); err != nil {
			return err
		}
		if result.Preview.Settings == nil {
			result.Preview.Settings = &settings
		}
		return nil
	})
	if err != nil {
		return Revision{}, err
	}
	return result, nil
}

func (s *Service) load(ctx context.Context, tx pgx.Tx, revision int64) (RevisionSummary, Settings, error) {
	var summary RevisionSummary
	var savedBy uuid.UUID
	var raw []byte
	err := tx.QueryRow(ctx, `SELECT revision, catalogue_release, saved_at, saved_by_user_id, settings FROM third_party_patcher_profile_revisions WHERE revision = $1 AND `+editorRelease, revision).Scan(&summary.Revision, &summary.Release, &summary.SavedAt, &savedBy, &raw)
	if errors.Is(err, pgx.ErrNoRows) {
		return summary, Settings{}, ErrNotFound
	}
	if err != nil {
		return summary, Settings{}, ErrUnavailable
	}
	summary.SavedAt, summary.SavedBy = summary.SavedAt.UTC(), savedBy.String()
	settings, err := DecodeSettings(raw, s.limits)
	if err != nil {
		return summary, Settings{}, ErrUnavailable
	}
	return summary, settings, nil
}

// authorise checks that the caller still holds the capability.
func authorise(ctx context.Context, tx pgx.Tx, session auth.Session, now time.Time, capability authz.Capability) error {
	err := auth.RequireActorCapability(ctx, tx, session, now, capability, auth.SignedIn)
	if errors.Is(err, auth.ErrSessionUnavailable) {
		return ErrForbidden
	}
	if err != nil {
		return ErrUnavailable
	}
	return nil
}

// available reports whether a save and a publication would pass that check now,
// so the page never offers a write the server refuses. Each write checks again.
func (s *Service) available(ctx context.Context, session auth.Session) (save, publish bool, err error) {
	if session.ReadGrant != nil {
		return false, false, nil
	}
	err = known(store.WithTx(ctx, s.pool, pgx.TxOptions{AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return ErrUnavailable
		}
		principal, err := auth.ObserveActorPrincipal(ctx, tx, session, now)
		if errors.Is(err, auth.ErrSessionUnavailable) {
			return nil
		}
		if err != nil {
			return ErrUnavailable
		}
		save, publish = principal.HasCompleteCapability(SaveCapability), principal.HasCompleteCapability(PublishCapability)
		return nil
	}))
	return save, publish, err
}

// writeDraft runs the save under the profile's write lock and the applicable
// session or exact agent-use check.
func (s *Service) writeDraft(ctx context.Context, session auth.Session, work func(tx pgx.Tx, userID, sessionID uuid.UUID, at time.Time) error) error {
	userID, sessionID, err := auth.OperationIdentity(session)
	if err != nil || session.ReadGrant != nil {
		return ErrForbidden
	}
	return known(store.WithTx(ctx, s.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return ErrUnavailable
		}
		if err := authorise(ctx, tx, session, now, SaveCapability); err != nil {
			return err
		}
		if err := lockProfile(ctx, tx); err != nil {
			return err
		}
		return work(tx, userID, sessionID, now.UTC().Truncate(time.Microsecond))
	}))
}

func lockProfile(ctx context.Context, tx pgx.Tx) error {
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('brewmdm.third-party-patcher.profile', 0))`); err != nil {
		return ErrUnavailable
	}
	return nil
}

// Save appends a revision. expectedRevision is the latest revision the caller
// read, 0 before the first. A document the release cannot express is refused
// with its issues and nothing is stored.
func (s *Service) Save(ctx context.Context, session auth.Session, tag string, settings Settings, expectedRevision int64) (Revision, error) {
	if !s.ready(ctx) {
		return Revision{}, ErrUnavailable
	}
	var result Revision
	err := s.writeDraft(ctx, session, func(tx pgx.Tx, userID, sessionID uuid.UUID, at time.Time) error {
		var current, next int64
		if err := tx.QueryRow(ctx, `SELECT
			(SELECT COALESCE(max(revision), 0) FROM third_party_patcher_profile_revisions WHERE `+editorRelease+`),
			COALESCE(max(revision), 0) + 1 FROM third_party_patcher_profile_revisions`).Scan(&current, &next); err != nil {
			return ErrUnavailable
		}
		if current != expectedRevision {
			return ErrConflict
		}
		preview, err := s.preview(tag, settings)
		if err != nil {
			return err
		}
		if preview.Settings == nil {
			return &IssuesError{Issues: preview.Issues}
		}
		encoded, err := json.Marshal(preview.Settings)
		if err != nil || len(encoded) > s.limits.SettingsBytes {
			return ErrInvalid
		}
		if _, err := tx.Exec(ctx, `INSERT INTO third_party_patcher_profile_revisions(revision, catalogue_release, settings, saved_by_user_id, saved_by_session_id, saved_at, agent_use_id)
VALUES ($1, $2, $3, $4, $5, $6, $7)`, next, tag, encoded, userID, uuid.NullUUID{UUID: sessionID, Valid: sessionID != uuid.Nil}, at, session.AgentUseID()); err != nil {
			return ErrUnavailable
		}
		result = Revision{RevisionSummary: RevisionSummary{Revision: next, Release: tag, SavedAt: at, SavedBy: userID.String()}, Preview: preview}
		return nil
	})
	if err != nil {
		return Revision{}, err
	}
	return result, nil
}

// Publish renders a saved revision and appends the exact bytes as the current
// publication. expectedPublication is the latest publication the caller read,
// and previewed the digests of the preview the caller read: a server that now
// renders the revision differently refuses it with ErrPreviewChanged. Any
// blocking issue refuses it too, and the last publication stands. An earlier
// revision is rendered again, so its bytes are this server's, not necessarily
// those an earlier publication of it holds.
func (s *Service) Publish(ctx context.Context, session auth.Session, revision, expectedPublication int64, previewed ProfileDigests) (Publication, error) {
	if !s.ready(ctx) {
		return Publication{}, ErrUnavailable
	}
	userID, sessionID, identityErr := auth.OperationIdentity(session)
	if identityErr != nil || session.ReadGrant != nil {
		return Publication{}, ErrForbidden
	}
	var result Publication
	err := known(store.WithTx(ctx, s.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return ErrUnavailable
		}
		if err := authorise(ctx, tx, session, now, PublishCapability); err != nil {
			return err
		}
		if err := lockProfile(ctx, tx); err != nil {
			return err
		}
		var current, published int64
		err = tx.QueryRow(ctx, `SELECT publication, revision`+editorPublications+` ORDER BY publication DESC LIMIT 1`).Scan(&current, &published)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return ErrUnavailable
		}
		if current != expectedPublication || current != 0 && published == revision {
			return ErrConflict
		}
		summary, settings, err := s.load(ctx, tx, revision)
		if err != nil {
			return err
		}
		preview, err := s.preview(summary.Release, settings)
		if err != nil {
			return err
		}
		if preview.Rendered == nil || hasSeverity(preview.Issues, SeverityBlocking) {
			return &IssuesError{Issues: preview.Issues}
		}
		if preview.Rendered.Digests() != previewed {
			return ErrPreviewChanged
		}
		raw := map[Payload][]byte{}
		for _, profile := range preview.Rendered.Profiles {
			raw[profile.Payload] = profile.Raw
		}
		// The publication itself is the effect: one source, held through commit.
		rows, err := tx.Query(ctx, `INSERT INTO third_party_patcher_profile_publications AS publications(publication, revision, catalogue_release, preferences_profile, notifications_profile, access_profile, published_by_user_id, published_by_session_id, published_by_agent_use_id, published_at)
SELECT COALESCE(max(publication), 0) + 1, $1, $2, $3, $4, $5, $6, $7, $8, $9
FROM third_party_patcher_profile_publications
RETURNING publication, revision, catalogue_release, published_at, published_by_user_id,
	encode(sha256(preferences_profile), 'hex'),
	COALESCE(encode(sha256(notifications_profile), 'hex'), ''),
	COALESCE(encode(sha256(access_profile), 'hex'), '')`,
			revision, summary.Release, raw[PayloadPreferences], raw[PayloadNotifier], raw[PayloadAccess], userID,
			uuid.NullUUID{UUID: sessionID, Valid: sessionID != uuid.Nil}, session.AgentUseID(), now.UTC().Truncate(time.Microsecond))
		if err != nil {
			return ErrUnavailable
		}
		if result, err = pgx.CollectExactlyOneRow(rows, scanPublication); err != nil {
			return ErrUnavailable
		}
		return nil
	}))
	if err != nil {
		return Publication{}, err
	}
	return result, nil
}

// Published is the current publication's exact profile bytes for the delivery
// that installs them (#1707). A nil payload was not included.
type Published struct {
	Publication   Publication
	Preferences   []byte
	Notifications []byte
	Access        []byte
}

// Published reads the current publication. ErrNotFound means nothing has been
// published, so nothing may be delivered.
func (s *Service) Published(ctx context.Context, tx pgx.Tx) (Published, error) {
	if !s.ready(ctx) || tx == nil {
		return Published{}, ErrUnavailable
	}
	var published Published
	var publishedBy uuid.UUID
	err := tx.QueryRow(ctx, `SELECT publication, revision, catalogue_release, published_at, published_by_user_id, preferences_profile, notifications_profile, access_profile`+editorPublications+` ORDER BY publication DESC LIMIT 1`).Scan(
		&published.Publication.Publication, &published.Publication.Revision, &published.Publication.Release, &published.Publication.PublishedAt, &publishedBy, &published.Preferences, &published.Notifications, &published.Access)
	if errors.Is(err, pgx.ErrNoRows) {
		return Published{}, ErrNotFound
	}
	if err != nil {
		return Published{}, fmt.Errorf("%w: published profile", ErrUnavailable)
	}
	published.Publication.PublishedAt, published.Publication.PublishedBy = published.Publication.PublishedAt.UTC(), publishedBy.String()
	return published, nil
}

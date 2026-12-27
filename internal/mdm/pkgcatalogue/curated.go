package pkgcatalogue

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"io"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue/observation"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue/titles"
	storepkg "github.com/m7kni/brewmdm-control-plane/internal/store"
)

// Transport budgets for a single small metadata document, not package limits.
const (
	releaseMetadataBudget   = 15 * time.Second
	maxReleaseMetadataBytes = 256 << 10
)

const mozillaFirefoxDiscoveryURL = "https://product-details.mozilla.org/1.0/firefox_versions.json"

type curatedRelease struct {
	version      string
	installerURL string
	digest       [sha256.Size]byte
}

// ReleaseCheck reports one metadata observation, not a verified package.
// An unsupported item was not checked.
type ReleaseCheck struct {
	Status    string     `json:"status"`
	Version   *string    `json:"version"`
	CheckedAt *time.Time `json:"checkedAt"`
	Reason    *string    `json:"reason"`
}

// CheckCuratedRelease checks the reviewed source matching the item's identity.
// It records the outcome without fetching an installer or changing a revision.
func (s *Service) CheckCuratedRelease(ctx context.Context, session auth.Session, itemID uuid.UUID) (ReleaseCheck, error) {
	who, err := browserActor(session)
	if err != nil {
		return ReleaseCheck{}, err
	}
	if itemID == uuid.Nil {
		return ReleaseCheck{}, ErrInvalid
	}
	var target itemTarget
	if err := storepkg.WithTx(ctx, s.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		if _, err := who.requireFresh(ctx, tx); err != nil {
			return err
		}
		var err error
		target, err = loadTarget(ctx, tx, itemID, false)
		return err
	}); err != nil {
		return ReleaseCheck{}, err
	}
	title, err := reviewedTitle(target)
	if err != nil {
		return ReleaseCheck{}, err
	}
	if title.ReleaseSource == nil {
		return ReleaseCheck{Status: "unsupported"}, nil
	}
	if !s.acquireImport() {
		return ReleaseCheck{}, ErrImportBusy
	}
	defer s.releaseImport()
	attemptedAt := time.Now().UTC()
	candidate, sourceErr := resolveCuratedRelease(ctx, s.sourceClient(), *title.ReleaseSource)
	check := releaseAttempt{item: itemID, title: title.ID, source: title.ReleaseSource.DiscoveryURL,
		attemptedAt: attemptedAt, checkedAt: time.Now().UTC(), version: candidate.version}
	if sourceErr != nil {
		check.reason = refusalSourceUnavailable
	}
	// The first transaction ended before the fetch. Check current authority
	// before recording or returning either result from the reviewed source.
	if err := storepkg.WithTx(ctx, s.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		if _, err := who.requireFresh(ctx, tx); err != nil {
			return err
		}
		if err := recordTitleRelease(ctx, tx, check); err != nil {
			return err
		}
		return s.recordManualRelease(ctx, tx, who, check)
	}); err != nil {
		return ReleaseCheck{}, err
	}
	if check.reason != "" {
		return ReleaseCheck{Status: "failed", CheckedAt: &check.checkedAt, Reason: &check.reason}, nil
	}
	return ReleaseCheck{Status: "observed", Version: &check.version, CheckedAt: &check.checkedAt}, nil
}

func (target itemTarget) matchesTitle(title titles.Title) bool {
	return target.installer == title.InstallerIdentifier && target.team == title.PublisherTeamID &&
		target.target.BundleIdentifier == title.TargetBundleIdentifier && target.target.VersionField == title.TargetVersionField
}

// ImportCuratedRevision checks a reviewed release source for an existing item
// and stages only a flat PKG whose signed app version matches that check.
// Only explicit item consent allows a strictly newer release to advance.
func (s *Service) ImportCuratedRevision(ctx context.Context, session auth.Session, itemID uuid.UUID, titleID string) (Revision, bool, error) {
	var admission curatedAdmission
	who, target, now, err := s.beginAdmission(ctx, session, itemID, &admission)
	if err != nil {
		return Revision{}, false, err
	}
	shipped, err := titles.Shipped()
	if err != nil {
		return Revision{}, false, err
	}
	i := slices.IndexFunc(shipped, func(title titles.Title) bool { return title.ID == titleID })
	if i < 0 {
		return Revision{}, false, ErrInvalid
	}
	title := shipped[i]
	if !target.matchesTitle(title) || (admission.before.title != "" && admission.before.title != title.ID) {
		return Revision{}, false, ErrConflict
	}
	if title.ReleaseSource == nil {
		// A reviewed identity or archive is not a reviewed release feed.
		// Leave manual intake available without guessing an upstream source.
		return Revision{}, false, ErrSourceUnavailable
	}
	if !s.acquireImport() {
		return Revision{}, false, ErrImportBusy
	}
	defer s.releaseImport()
	client := s.sourceClient()
	candidate, err := resolveCuratedRelease(ctx, client, *title.ReleaseSource)
	if err != nil {
		err = s.refuseSource(ctx, who, itemID, refusalSourceUnavailable)
		s.recordStageCheck(ctx, who, itemID, title.ID, title.ReleaseSource.DiscoveryURL, now, Revision{}, err)
		return Revision{}, false, err
	}
	admission.check = releaseAttempt{item: itemID, title: title.ID, source: title.ReleaseSource.DiscoveryURL, attemptedAt: now, version: candidate.version}
	revision, created, err := s.fetchCurated(ctx, who, target, now, client, candidate, &admission)
	if err != nil || admission.before.title == "" {
		s.recordStageCheck(ctx, who, itemID, title.ID, title.ReleaseSource.DiscoveryURL, now, revision, err)
	}
	return revision, created, err
}

// Interactive and scheduled imports enforce the same reviewed installer and digest rules.
func (s *Service) fetchCurated(ctx context.Context, who actor, target itemTarget, now time.Time, client *http.Client, candidate curatedRelease, admission *curatedAdmission) (Revision, bool, error) {
	kind := sourceFlatPackage
	var digest *[sha256.Size]byte
	if admission.check.source == microsoftEdgeDiscoveryURL {
		kind, digest = sourceExactFlatPackage, &candidate.digest
	}
	return s.fetchAndAdmit(ctx, who, admission.check.item, target, now, client, candidate.installerURL, digest, admission, kind)
}

func resolveCuratedRelease(ctx context.Context, client *http.Client, source titles.ReleaseSource) (curatedRelease, error) {
	// Reviewed sources currently select stable universal macOS installers.
	// Never substitute an architecture-specific feed or a different channel.
	if source.Channel != "stable" || !slices.Equal(source.Architectures, []string{"arm64", "x86_64"}) {
		return curatedRelease{}, ErrSourceUnavailable
	}
	if _, ok := parseSourceURL(source.DiscoveryURL, false); !ok {
		return curatedRelease{}, ErrSourceUnavailable
	}
	ctx, cancel := context.WithTimeout(ctx, releaseMetadataBudget)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, source.DiscoveryURL, nil)
	if err != nil {
		return curatedRelease{}, ErrSourceUnavailable
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "BrewMDM package catalogue")
	// Unlike installers, the metadata feed has exactly one reviewed location.
	metadataClient := *client
	metadataClient.CheckRedirect = refuseSourceRedirect
	response, err := metadataClient.Do(req)
	if err != nil {
		return curatedRelease{}, ErrSourceUnavailable
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK {
		return curatedRelease{}, ErrSourceUnavailable
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, maxReleaseMetadataBytes+1))
	if err != nil || len(raw) > maxReleaseMetadataBytes {
		return curatedRelease{}, ErrSourceUnavailable
	}
	var candidate curatedRelease
	if source.DiscoveryURL == microsoftEdgeDiscoveryURL {
		candidate = edgeStableRelease(raw, source)
	} else {
		candidate.version = curatedReleaseVersion(raw, source)
		candidate.installerURL = strings.ReplaceAll(source.InstallerURL, "{version}", candidate.version)
	}
	limits, err := observation.LimitsV1()
	if err != nil || !strings.Contains(candidate.version, ".") || observation.CompareVersions(candidate.version, candidate.version, limits) != 0 {
		return curatedRelease{}, ErrSourceUnavailable
	}
	if _, ok := parseSourceURL(candidate.installerURL, false); !ok {
		return curatedRelease{}, ErrSourceUnavailable
	}
	return candidate, nil
}

func curatedReleaseVersion(raw []byte, source titles.ReleaseSource) string {
	if source.DiscoveryURL == mozillaFirefoxDiscoveryURL {
		// Mozilla publishes stable, ESR and prerelease versions in one feed.
		// Only the stable release maps to this reviewed installer template.
		if source.Token != "firefox" {
			return ""
		}
		const key = "LATEST_FIREFOX_VERSION"
		return releaseObject(raw, key).text(key)
	}
	fields := releaseObject(raw, "token", "version")
	if source.Token == "" || fields.text("token") != source.Token {
		return ""
	}
	return fields.text("version")
}

type releaseValues map[string]json.RawMessage

func (fields releaseValues) text(name string) string {
	var text string
	if json.Unmarshal(fields[name], &text) != nil {
		return ""
	}
	return text
}

// releaseObject reads only reviewed fields. A duplicate selected field is
// ambiguous, even when a conventional JSON decoder would keep the last value.
func releaseObject(raw []byte, names ...string) releaseValues {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	if token, err := decoder.Token(); err != nil || token != json.Delim('{') {
		return nil
	}
	fields := make(releaseValues, len(names))
	for decoder.More() {
		key, err := decoder.Token()
		if err != nil {
			return nil
		}
		name, ok := key.(string)
		if !ok {
			return nil
		}
		var value json.RawMessage
		if err := decoder.Decode(&value); err != nil {
			return nil
		}
		if slices.Contains(names, name) {
			if _, exists := fields[name]; exists {
				return nil
			}
			fields[name] = value
		}
	}
	if token, err := decoder.Token(); err != nil || token != json.Delim('}') {
		return nil
	}
	if _, err := decoder.Token(); err != io.EOF {
		return nil
	}
	return fields
}

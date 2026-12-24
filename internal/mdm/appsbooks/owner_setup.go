package appsbooks

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
)

// ErrRegistrationIncomplete means an admitted Apple claim may have taken effect
// while local activation remains incomplete.
var ErrRegistrationIncomplete = errors.New("apps and books registration incomplete")

// ErrTokenRejected means Apple rejected the presented content token.
var ErrTokenRejected = errors.New("apps and books content token rejected")

// RegistrationInput carries the token and optional local display name. The
// optional expected identifier pins the location shown in a preview or selected
// for recovery; it never supplies the registered location's identity.
type RegistrationInput struct {
	ContentToken       []byte
	DisplayName        string
	ExpectedLibraryUID string
	RecoverIncomplete  bool
}

// LocationPreview is Apple's location and expiry, with no credential material.
type LocationPreview struct {
	LibraryUID   string    `json:"libraryUid"`
	LocationName string    `json:"locationName"`
	ExpiresAt    time.Time `json:"expiresAt"`
}

// retryState is how often a question to Apple had no useful answer, and when to
// ask it again. It is kept in memory: after a restart everything is asked again.
type retryState struct {
	tries  int
	nextAt time.Time
}

// OwnerSetup registers a dedicated Apps and Books location and refreshes a
// bounded catalogue observation using its active encrypted credential.
type OwnerSetup struct {
	custody      *Custody
	transport    http.RoundTripper
	maxUnits     int
	now          func() time.Time
	unownedMu    sync.Mutex
	unownedPolls map[uuid.UUID]retryState
	bundleMu     sync.Mutex
	bundleTries  map[string]retryState // by adamId
}

// LocationRegistration is a value-free receipt for the registered location.
type LocationRegistration struct {
	UnitID       string `json:"unitId"`
	LibraryUID   string `json:"libraryUid"`
	AssetRefresh string `json:"assetRefresh"`
}

// NewOwnerSetup composes the existing custody domain with Apple's client
// context verification and the retained catalogue observation writer.
func NewOwnerSetup(config CustodyConfig, transport http.RoundTripper, maxUnits uint64) (*OwnerSetup, error) {
	if !config.Enabled || maxUnits == 0 || maxUnits >= math.MaxInt32 {
		return nil, ErrInvalid
	}
	setup := &OwnerSetup{transport: transport, maxUnits: int(maxUnits)}
	config.Verify = setup.verify
	custody, err := NewCustody(config)
	if err != nil {
		return nil, err
	}
	setup.custody = custody
	return setup, nil
}

// CatalogueRefreshInterval uses the configured provider service-config
// freshness interval. The application owns the worker and its lifecycle.
func CatalogueRefreshInterval() time.Duration {
	return time.Duration(limits.ConfigRefreshSeconds) * time.Second
}

func (s *OwnerSetup) verify(ctx context.Context, token []byte, unit Unit) (VerifiedLibrary, error) {
	client := NewClient(s.transport, nil)
	current, err := client.readLocation(ctx, token)
	if err != nil {
		return VerifiedLibrary{}, err
	}
	owned, err := client.checkLocationClaim(current, unit)
	if err != nil || !owned {
		return VerifiedLibrary{}, ErrOwnership
	}
	return VerifiedLibrary{LibraryUID: current.UID, MdmInfo: *current.MdmInfo, ExpiresAt: current.ExpiresAt}, nil
}

func (s *OwnerSetup) registrationUnit(libraryUID string) Unit {
	instanceID := s.custody.config.InstanceID
	unitID := uuid.NewSHA1(instanceID, []byte("brewmdm.apps-books:"+libraryUID)).String()
	return Unit{ID: unitID, UID: libraryUID, MdmInfo: MdmInfo{
		ID: instanceID.String(), Name: "BrewMDM", Metadata: unitID,
	}}
}

func (s *OwnerSetup) inspectRegistrationToken(ctx context.Context, session auth.Session, admit custodyAdmission, token []byte) (locationContext, time.Time, error) {
	expiry, err := s.tokenExpiry(token)
	if err != nil {
		return locationContext{}, time.Time{}, err
	}
	if err := s.custody.authorizedTx(ctx, &session, admit, func(_ pgx.Tx, now time.Time) error {
		if !expiry.After(now) {
			return ErrInvalid
		}
		return nil
	}); err != nil {
		return locationContext{}, time.Time{}, err
	}
	current, err := NewClient(s.transport, nil).readLocation(ctx, token)
	if err != nil {
		return locationContext{}, time.Time{}, err
	}
	current.Name = strings.TrimSpace(current.Name)
	if !validLibraryUID(current.UID) || current.Name == "" || strings.ContainsRune(current.Name, 0) {
		return locationContext{}, time.Time{}, ErrUpstream
	}
	if !current.ExpiresAt.After(time.Now()) {
		return locationContext{}, time.Time{}, ErrTokenRejected
	}
	return current, expiry, nil
}

// Preview reads a token's location without claiming it or storing the token.
func (s *OwnerSetup) Preview(ctx context.Context, session auth.Session, token []byte) (LocationPreview, error) {
	ctx, cancel := s.custody.operation(ctx)
	defer cancel()
	// Preview and registration both upload secret material, so both keep
	// step-up (owner decision P4, #1550).
	admit := s.custody.authorizeStepUp
	current, _, err := s.inspectRegistrationToken(ctx, session, admit, token)
	if err != nil {
		return LocationPreview{}, err
	}
	if _, err := NewClient(s.transport, nil).checkLocationClaim(current, s.registrationUnit(current.UID)); err != nil {
		return LocationPreview{}, err
	}
	if err := s.custody.authorizedTx(ctx, &session, admit, func(pgx.Tx, time.Time) error { return nil }); err != nil {
		return LocationPreview{}, err
	}
	return LocationPreview{LibraryUID: current.UID, LocationName: current.Name, ExpiresAt: current.ExpiresAt}, nil
}

// Register uses Apple's identifier for a dedicated location. The same instance
// may resume its exact existing provider claim without changing its name.
func (s *OwnerSetup) Register(ctx context.Context, session auth.Session, input RegistrationInput) (LocationRegistration, error) {
	confirmUID, token, recoverIncomplete := input.ExpectedLibraryUID, input.ContentToken, input.RecoverIncomplete
	if (confirmUID != "" || recoverIncomplete) && !validLibraryUID(confirmUID) || strings.ContainsRune(input.DisplayName, 0) {
		return LocationRegistration{}, ErrInvalid
	}
	ctx, cancel := s.custody.operation(ctx)
	defer cancel()
	admit := s.custody.authorizeStepUp
	current, expiry, err := s.inspectRegistrationToken(ctx, session, admit, token)
	if err != nil {
		return LocationRegistration{}, err
	}
	if confirmUID != "" && confirmUID != current.UID {
		return LocationRegistration{}, ErrOwnership
	}
	name := strings.TrimSpace(input.DisplayName)
	if name == "" {
		name = current.Name
	}
	// A byte can expand to six bytes in JSON. Bound the label selected for
	// storage before admitting a claim, so a full locations read stays usable.
	if len(name) > s.custody.bounds.LocationDisplayNameBytes {
		return LocationRegistration{}, ErrInvalid
	}
	unit := s.registrationUnit(current.UID)
	unitID := uuid.MustParse(unit.ID)
	var existing pgtype.UUID
	err = s.custody.authorizedTx(ctx, &session, admit, func(tx pgx.Tx, now time.Time) error {
		if !expiry.After(now) {
			return ErrInvalid
		}
		err := tx.QueryRow(ctx, `SELECT credential_version FROM mdm_apps_books_custody_heads WHERE unit_id=$1`, unitID).Scan(&existing)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		return err
	})
	if err != nil {
		return LocationRegistration{}, err
	}
	version := uuid.UUID(existing.Bytes)
	if existing.Valid {
		if recoverIncomplete {
			return LocationRegistration{}, ErrConflict
		}
		if err := s.requireMatchingToken(ctx, unitID, version, token); err != nil {
			return LocationRegistration{}, err
		}
		if _, err := s.verify(ctx, token, unit); err != nil {
			return LocationRegistration{}, err
		}
		err = s.custody.authorizedTx(ctx, &session, admit, func(tx pgx.Tx, now time.Time) error {
			if _, err := s.checkCurrent(ctx, tx, unitID, version, now); err != nil {
				return err
			}
			return recordSetupResource(ctx, tx, session, unitID)
		})
	} else {
		version, err = s.claimAndActivate(ctx, session, admit, unit, unitID, name, current, token, expiry, recoverIncomplete)
	}
	if err != nil {
		return LocationRegistration{}, err
	}
	result := LocationRegistration{UnitID: unit.ID, LibraryUID: unit.UID, AssetRefresh: "recorded"}
	if recorded, err := s.refresh(ctx, unitID, version); err != nil || !recorded {
		result.AssetRefresh = "pending"
	}
	return result, nil
}

func (s *OwnerSetup) requireMatchingToken(ctx context.Context, unit, version uuid.UUID, presented []byte) error {
	var matched bool
	err := s.custody.withCurrentToken(ctx, unit, version, func(current []byte) error {
		matched = subtle.ConstantTimeCompare(current, presented) == 1
		return nil
	})
	if err != nil {
		return err
	}
	if !matched {
		// A different token requires explicit credential renewal.
		return ErrConflict
	}
	return nil
}

// LibraryUIDMaxLength is the persisted bound for an Apple library identifier.
const LibraryUIDMaxLength = 128

func validLibraryUID(value string) bool {
	if value == "" || len(value) > LibraryUIDMaxLength {
		return false
	}
	for _, c := range value {
		if !strings.ContainsRune("0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz-_", c) {
			return false
		}
	}
	return true
}

func (s *OwnerSetup) tokenExpiry(token []byte) (time.Time, error) {
	if len(token) == 0 || len(token) > s.custody.bounds.CustodyTokenBytes || bytes.ContainsAny(token, "\r\n\t ") {
		return time.Time{}, ErrInvalid
	}
	decoded := make([]byte, base64.StdEncoding.DecodedLen(len(token)))
	defer clear(decoded)
	n, err := base64.StdEncoding.Strict().Decode(decoded, token)
	if err != nil {
		return time.Time{}, ErrInvalid
	}
	var tokenBounds struct {
		Expiry string `json:"expDate"`
	}
	if !catalogueUniqueJSON(decoded[:n]) || json.Unmarshal(decoded[:n], &tokenBounds) != nil {
		return time.Time{}, ErrInvalid
	}
	expiry, err := appleExpiry(tokenBounds.Expiry)
	if err != nil {
		return time.Time{}, ErrInvalid
	}
	return expiry, nil
}

// Reconcile retains one recent unlimited Apps and Books page for each active
// location, then advances managed installs for assigned apps. Failed provider
// reads preserve the previous observation.
func (s *OwnerSetup) Reconcile(ctx context.Context) error {
	return errors.Join(s.reconcileCatalogue(ctx), s.reconcileLicenceUsers(ctx), s.reconcileGroupLicences(ctx), s.pollUnownedJobs(ctx))
}

func (s *OwnerSetup) reconcileCatalogue(ctx context.Context) error {
	listCtx, cancel := s.custody.operation(ctx)
	rows, err := s.custody.config.Pool.Query(listCtx, `SELECT h.unit_id,h.credential_version
 FROM mdm_apps_books_custody_heads h
 JOIN mdm_apps_books_custody_records r ON r.id=h.credential_version
 LEFT JOIN mdm_apps_books_catalogue_asset_observations o ON o.unit_id=h.unit_id
 WHERE NOT h.quarantined AND r.expires_at>clock_timestamp()
 ORDER BY o.latest_attempt_at NULLS FIRST,h.unit_id LIMIT $1`, s.maxUnits)
	if err != nil {
		cancel()
		return ErrCustody
	}
	targets, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (custodyTarget, error) {
		var target custodyTarget
		err := row.Scan(&target.unit, &target.version)
		return target, err
	})
	cancel()
	if err != nil {
		return ErrCustody
	}
	var failure error
	for _, target := range targets {
		if _, err := s.refresh(ctx, target.unit, target.version); err != nil {
			failure = err
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
	}
	// Installs follow the refresh so a newly observed asset is looked up in the
	// same pass; they also run when no catalogue refresh succeeded.
	if err := s.reconcileInstalls(ctx, targets); err != nil {
		failure = err
	}
	return failure
}

type activeToken struct{ value []byte }

func (t activeToken) Token(context.Context, string) ([]byte, error) {
	return t.value, nil
}

func (s *OwnerSetup) refresh(ctx context.Context, unitID, version uuid.UUID) (bool, error) {
	var head custodyHead
	var startedAt time.Time
	readCtx, cancelRead := s.custody.operation(ctx)
	err := s.custody.tx(readCtx, nil, func(tx pgx.Tx, now time.Time) error {
		var err error
		head, err = s.checkCurrent(readCtx, tx, unitID, version, now)
		startedAt = now
		return err
	})
	cancelRead()
	if err != nil {
		return false, err
	}
	var page *AssetsPage
	getErr := s.custody.withCurrentToken(ctx, unitID, version, func(token []byte) error {
		client := NewClient(s.transport, activeToken{token})
		if err := client.SyncConfig(ctx); err != nil {
			return err
		}
		var err error
		page, err = client.GetAssets(ctx, head.unit, AssetsPageRequest{Unlimited: true})
		return err
	})
	writeCtx, cancelWrite := s.custody.operation(ctx)
	defer cancelWrite()
	err = s.custody.tx(writeCtx, nil, func(tx pgx.Tx, now time.Time) error {
		if current, err := s.checkCurrent(writeCtx, tx, unitID, version, now); err != nil || current != head {
			return ErrConflict
		}
		if getErr != nil {
			return RecordAssetsUnavailableTx(writeCtx, tx, unitID, startedAt)
		}
		page.RecordedAt = startedAt
		_, err := RecordAssetsPageTx(writeCtx, tx, page)
		return err
	})
	return getErr == nil && err == nil, err
}

func (s *OwnerSetup) checkCurrent(ctx context.Context, tx pgx.Tx, unitID, version uuid.UUID, now time.Time) (custodyHead, error) {
	head, err := lockCustody(ctx, tx, unitID)
	if err != nil {
		return custodyHead{}, err
	}
	if head.quarantined || head.version != (pgtype.UUID{Bytes: version, Valid: true}) {
		return custodyHead{}, ErrConflict
	}
	record, err := readCustodyRecord(ctx, tx, version)
	if err != nil || !record.expiry.Time.After(now) {
		return custodyHead{}, ErrCustody
	}
	return head, nil
}

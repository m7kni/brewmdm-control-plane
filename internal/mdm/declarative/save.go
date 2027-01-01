package declarative

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"mime"
	"net/url"
	"slices"
	"sort"
	"strings"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/assetstorage"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/updateenforcement"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/validationtarget"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	"github.com/m7kni/brewmdm-control-plane/internal/pgconv"
	storepkg "github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
)

var errDeclarationValidation = errors.New("declarative declaration validation failed")

// ErrProfileRouteDeclarationReserved prevents generic declaration mutation
// surfaces from taking ownership of the profile-intent-only legacy type.
var ErrProfileRouteDeclarationReserved = errors.New("legacy profile declaration is reserved to profile routing")

// MaximumAssetBytes is the largest hosted file a save accepts for a
// declaration type and the file's media type. Both limits come from
// api/admin-api-limits.v1.json. A credential document, or a data file a device
// parses whole (JSON, property list, XML or text, such as a managed app
// configuration or a profile), is bounded by declarationAssetBytes, which is
// also the most the JSON save carries. Any other data file, such as a macOS
// managed service or background-task archive, is bounded by the larger
// declarationArchiveAssetBytes, which the binary upload route carries. It is
// zero, so every file is refused, when the limits cannot be read.
func MaximumAssetBytes(declarationType, contentType string) int {
	limits, err := adminapi.LimitsV1()
	if err != nil {
		return 0
	}
	if archiveAsset(declarationType, contentType) {
		return int(limits.DeclarationArchiveAssetBytes) // #nosec G115 -- the limits reader keeps it below MaxInt32.
	}
	return int(limits.DeclarationAssetBytes) // #nosec G115 -- the limits reader keeps it below MaxInt32.
}

// archiveAsset reports whether a hosted file takes the larger archive limit:
// a com.apple.asset.data file whose media type a device does not parse whole.
func archiveAsset(declarationType, contentType string) bool {
	if declarationType != dataAssetType {
		return false
	}
	mediaType, _, err := mime.ParseMediaType(contentType)
	if err != nil || strings.HasPrefix(mediaType, "text/") || strings.HasSuffix(mediaType, "+json") || strings.HasSuffix(mediaType, "+xml") {
		return false
	}
	switch mediaType {
	case "application/json", "application/plist", "application/x-plist", "application/xml":
		return false
	}
	return true
}

func validAssetInput(declarationType, contentType string, content []byte) bool {
	if contentType == "" || len(contentType) > 255 || strings.ContainsAny(contentType, "\r\n") || len(content) == 0 || len(content) > MaximumAssetBytes(declarationType, contentType) {
		return false
	}
	mediaType, _, err := mime.ParseMediaType(contentType)
	return err == nil && strings.Count(mediaType, "/") == 1
}

// DeriveAssetReferencePayload builds an authenticated hosted Reference.
// Callers must not merge or overwrite an operator-supplied Reference. For
// credential assets, Apple's Reference permits omitting both Hash-SHA-256 and Size.
func DeriveAssetReferencePayload(payload []byte, assetOrigin string, locator uuid.UUID, declarationType, contentType string, content []byte) ([]byte, error) {
	if assetOrigin == "" || locator == uuid.Nil || !validAssetInput(declarationType, contentType, content) {
		return nil, errors.New("declarative asset delivery is not configured")
	}
	origin, err := url.Parse(assetOrigin)
	if err != nil || origin.Scheme != "https" || origin.Opaque != "" || origin.Host == "" || origin.Hostname() == "" || origin.User != nil || origin.Path != "" || origin.RawPath != "" || origin.RawQuery != "" || origin.Fragment != "" || origin.ForceQuery || origin.String() != assetOrigin || strings.ToLower(origin.Host) != origin.Host || strings.ToLower(origin.Hostname()) != origin.Hostname() || origin.Port() == "443" || strings.HasSuffix(origin.Hostname(), ".") {
		return nil, errors.New("declarative asset delivery is not configured")
	}
	var document map[string]any
	if err := json.Unmarshal(payload, &document); err != nil || document == nil {
		return nil, errDeclarationValidation
	}
	if _, exists := document["Reference"]; exists {
		return nil, errDeclarationValidation
	}
	reference := map[string]any{
		"DataURL":     assetOrigin + "/mdm/v1/assets/" + locator.String(),
		"ContentType": contentType,
	}
	if !assetstorage.IsCredential(declarationType) {
		digest := sha256.Sum256(content)
		reference["Size"] = len(content)
		reference["Hash-SHA-256"] = hex.EncodeToString(digest[:])
	}
	document["Reference"] = reference
	document["Authentication"] = map[string]any{"Type": "MDM"}
	derived, err := json.Marshal(document)
	if err != nil {
		return nil, errDeclarationValidation
	}
	return derived, nil
}

// SaveRequest creates a declaration or appends a new immutable revision. New
// enrolment assignments are made in the same transaction as the revision and
// every affected persisted manifest is recomputed before that transaction
// commits.
type SaveRequest struct {
	restore          *RevisionRestore
	DeclarationID    uuid.UUID
	DeclarationClass string
	DeclarationType  string
	Identifier       string
	Payload          []byte
	EnrolmentIDs     []uuid.UUID
	Asset            *AssetInput
	// ProtectedValues are the decisions about relay header values sealed beside
	// the payload (see protected.go). Operator-origin saves only.
	ProtectedValues []ProtectedValueInput `json:"-"`
	// protected is the plan a caller already made of ProtectedValues under the
	// declaration lock; nil has the save make it.
	protected                       *protectedPlan
	protectedOwner                  *operatorActor
	deadlineAcknowledgementsPresent bool
	// agentPackageRevision lets ReconcileAgentPackageInstallBehavior revise an
	// existing agent-origin declaration. Unexported: no caller can select it.
	agentPackageRevision bool
	optionalPackage      bool
	// managedApp lets PublishManagedAppTx store an Apps and Books app pair under
	// ManagedAppPrefix. Unexported: no caller can select it.
	managedApp bool

	// deferredManifests is set by compound saves whose final owner evaluates
	// all affected enrolments after the last declaration mutation.
	deferredManifests *[]pgtype.UUID

	// DisplayName is the operator-chosen name of the declaration. Empty leaves
	// the stored name unchanged (a create stores none); the save path never
	// clears it. Only the rename route (OperatorService.Rename) can clear it.
	// Operator-origin saves only. Excluded from the deadline fingerprint.
	DisplayName string `json:"-"`
	// Actor is the saving user, recorded on the new revision. The zero value
	// records no author. Operator-origin saves only.
	Actor uuid.UUID `json:"-"`
}

type AssetInput struct {
	ContentType string
	Content     []byte
}

// Save appends a declaration revision and persists the manifests which that
// change affects. Existing declarations are selected by DeclarationID; a zero
// value creates the declaration first.
func (engine *PostgresEngine) Save(ctx context.Context, request SaveRequest) (uuid.UUID, error) {
	if engine == nil || engine.pool == nil {
		return uuid.Nil, errors.New("declarative save request is invalid")
	}
	var declarationID uuid.UUID
	err := storepkg.WithTx(ctx, engine.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		var err error
		declarationID, err = engine.saveTx(ctx, tx, request)
		return err
	})
	return declarationID, err
}

func (engine *PostgresEngine) saveTx(ctx context.Context, tx pgx.Tx, request SaveRequest, scopes ...*mdmboundary.TargetMutationScope) (uuid.UUID, error) {
	return engine.saveTxWithOrigin(ctx, tx, request, "operator", scopes...)
}

// SaveProfileRouteLegacy is the sole internal entry point for a legacy
// profile declaration. The caller must derive ProfileURL from its immutable
// profile row; generic Save cannot select this origin.
func (engine *PostgresEngine) SaveProfileRouteLegacy(ctx context.Context, request SaveRequest) (uuid.UUID, error) {
	if engine == nil || engine.pool == nil || request.DeclarationType != "com.apple.configuration.legacy" {
		return uuid.Nil, ErrProfileRouteDeclarationReserved
	}
	var declarationID uuid.UUID
	err := storepkg.WithTx(ctx, engine.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		var err error
		scope, err := lockSaveTargetScope(ctx, tx, request)
		if err != nil {
			return err
		}
		declarationID, err = engine.SaveProfileRouteLegacyTx(ctx, tx, scope, request)
		return err
	})
	return declarationID, err
}

// SaveProfileRouteLegacyTx is the transaction-bound profile-intent entry
// point. The profile service owns the surrounding assignment, declaration,
// manifest and command transaction, so this method never commits separately.
func (engine *PostgresEngine) SaveProfileRouteLegacyTx(ctx context.Context, tx pgx.Tx, scope *mdmboundary.TargetMutationScope, request SaveRequest) (uuid.UUID, error) {
	return engine.saveProfileRouteLegacyTx(ctx, tx, scope, request, true)
}

// StoreLayerProfileRouteLegacyTx stores one pair and its manifest so the layer
// owner can queue its profile command. It leaves automatic sync debt for the
// transaction owner to settle after all units have been applied.
func (engine *PostgresEngine) StoreLayerProfileRouteLegacyTx(ctx context.Context, tx pgx.Tx, scope *mdmboundary.TargetMutationScope, request SaveRequest) (uuid.UUID, error) {
	if len(request.EnrolmentIDs) != 1 || request.DeclarationType != "com.apple.configuration.legacy" {
		return uuid.Nil, ErrProfileRouteDeclarationReserved
	}
	return engine.saveProfileRouteLegacyTx(ctx, tx, scope, request, false)
}

// SettleLayerProfileSyncTx settles only the automatic sync after the layer
// owner's last recompute. Profile-owned queue entries cannot cover this duty.
func SettleLayerProfileSyncTx(ctx context.Context, tx pgx.Tx, scope *mdmboundary.TargetMutationScope, enrolment uuid.UUID) error {
	if err := scope.Require(tx, []uuid.UUID{enrolment}); err != nil {
		return err
	}
	return settleMissedEvaluation(ctx, mdmdb.New(tx), pgconv.ZeroToNullUUID(enrolment))
}

func (engine *PostgresEngine) saveProfileRouteLegacyTx(ctx context.Context, tx pgx.Tx, scope *mdmboundary.TargetMutationScope, request SaveRequest, settle bool) (uuid.UUID, error) {
	if err := scope.Require(tx, request.EnrolmentIDs); err != nil {
		return uuid.Nil, err
	}
	if engine == nil || engine.pool == nil || tx == nil || (request.DeclarationType != "com.apple.configuration.legacy" && request.DeclarationType != interactiveProfile) {
		return uuid.Nil, ErrProfileRouteDeclarationReserved
	}
	// A fully withdrawn assignment drops its live declaration pointer, not the
	// immutable declaration identity. A later route return revises that identity.
	if request.DeclarationID == uuid.Nil {
		err := tx.QueryRow(ctx, `SELECT id FROM mdm_declarations WHERE identifier=$1 AND origin='profile_route' FOR UPDATE`, request.Identifier).Scan(&request.DeclarationID)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return uuid.Nil, err
		}
	}
	var affected []pgtype.UUID
	request.deferredManifests = &affected
	declarationID, err := engine.saveTxWithOrigin(ctx, tx, request, "profile_route", scope)
	if err != nil {
		return uuid.Nil, err
	}
	// Both declarations and the final manifest commit with the caller's
	// assignment generation. The identifier is stable across route re-entry.
	activation := SaveRequest{DeclarationClass: "activation", DeclarationType: "com.apple.activation.simple", Identifier: ProfileRouteActivationIdentifier(request.Identifier), EnrolmentIDs: request.EnrolmentIDs, deferredManifests: &affected}
	activation.Payload, err = json.Marshal(map[string]any{"StandardConfigurations": []string{request.Identifier}})
	if err != nil {
		return uuid.Nil, err
	}
	err = tx.QueryRow(ctx, `SELECT id FROM mdm_declarations WHERE identifier=$1 AND origin='profile_route' FOR UPDATE`, activation.Identifier).Scan(&activation.DeclarationID)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return uuid.Nil, err
	}
	if _, err := engine.saveTxWithOrigin(ctx, tx, activation, "profile_route", scope); err != nil {
		return uuid.Nil, err
	}
	queries := mdmdb.New(tx)
	for _, id := range affected {
		if !settle && id != pgconv.ZeroToNullUUID(request.EnrolmentIDs[0]) {
			return uuid.Nil, mdmboundary.ErrTargetMutationSetChanged
		}
		if err := storeManifest(ctx, queries, id, engine.statusSubscriptionsEnabled); err != nil {
			return uuid.Nil, err
		}
		if settle {
			if err := settleMissedEvaluation(ctx, queries, id); err != nil {
				return uuid.Nil, err
			}
		}
	}
	return declarationID, nil
}

// ProfileRouteActivationIdentifier derives the activation from the route's
// assignment-derived configuration identifier, without a second mutable key.
func ProfileRouteActivationIdentifier(configurationIdentifier string) string {
	return configurationIdentifier + ".activation"
}

func (engine *PostgresEngine) saveTxWithOrigin(ctx context.Context, tx pgx.Tx, request SaveRequest, origin string, scopes ...*mdmboundary.TargetMutationScope) (uuid.UUID, error) {
	if request.DeclarationType == statusSubscriptionType || strings.HasPrefix(request.Identifier, statusSubscriptionPrefix) {
		return uuid.Nil, ErrStatusSubscriptionDeclarationReserved
	}
	if reservedServerCapabilities(request.DeclarationType, request.Identifier) {
		return uuid.Nil, ErrServerCapabilitiesReserved
	}
	operatorOrigin := origin == "operator"
	if operatorOrigin {
		// Enforce-latest sources are created only by CreateCohortUpdateSourceTx.
		if strings.HasPrefix(request.Identifier, CohortUpdateSourcePrefix) {
			return uuid.Nil, ErrCohortUpdateSourceReserved
		}
		if request.DeclarationType == interactiveProfile || request.DeclarationType == "com.apple.configuration.legacy" || strings.HasPrefix(request.Identifier, "com.brewmdm.profile.") || strings.HasPrefix(request.Identifier, "com.brewmdm.layer.") || strings.HasPrefix(request.Identifier, "app.brewmdm.") && !request.optionalPackage && !request.managedApp {
			return uuid.Nil, ErrProfileRouteDeclarationReserved
		}
	}
	if origin == "profile_route" && request.DeclarationType != interactiveProfile && request.DeclarationType != dataAssetType && request.DeclarationType != "com.apple.configuration.legacy" && request.DeclarationType != "com.apple.activation.simple" {
		return uuid.Nil, ErrProfileRouteDeclarationReserved
	}
	if origin == "agent_package" && (!strings.HasPrefix(request.Identifier, agentPackagePrefix) || (request.DeclarationID != uuid.Nil && !request.agentPackageRevision) || (request.DeclarationType != "com.apple.configuration.package" && request.DeclarationType != "com.apple.activation.simple")) {
		return uuid.Nil, ErrAgentPackageReserved
	}
	if engine == nil || tx == nil {
		return uuid.Nil, errors.New("declarative save request is invalid")
	}
	if engine == nil || engine.pool == nil || request.DeclarationType == "" || request.Identifier == "" || len(request.Payload) == 0 {
		return uuid.Nil, errors.New("declarative save request is invalid")
	}
	if request.DeclarationID == uuid.Nil && !validDeclarationClass(request.DeclarationClass) {
		return uuid.Nil, fmt.Errorf("invalid declaration class %q", request.DeclarationClass)
	}
	if (request.DisplayName != "" || request.Actor != uuid.Nil || len(request.ProtectedValues) > 0) && origin != "operator" {
		return uuid.Nil, errDeclarationValidation
	}
	if request.DisplayName != "" && !ValidOperatorDisplayName(request.DisplayName) {
		return uuid.Nil, errDeclarationValidation
	}
	if request.Asset != nil && request.DeclarationID != uuid.Nil && !operatorOrigin {
		return uuid.Nil, errors.New("assets may only replace an operator asset declaration")
	}
	if request.Asset != nil && request.DeclarationClass != "asset" {
		return uuid.Nil, errors.New("assets require an asset declaration")
	}
	if request.Asset != nil && InlineAssetType(request.DeclarationType) {
		return uuid.Nil, errors.New("an inline asset declaration takes no uploaded asset")
	}
	if request.Asset != nil && !validAssetInput(request.DeclarationType, request.Asset.ContentType, request.Asset.Content) {
		return uuid.Nil, errors.New("declaration asset is invalid")
	}
	if request.Asset != nil {
		if err := validateAssetContent(request.DeclarationType, request.Asset.ContentType, request.Asset.Content); err != nil {
			return uuid.Nil, err
		}
	}
	request.Payload = withAgentBinaries(request.DeclarationType, request.Payload)
	var payload map[string]any
	if err := json.Unmarshal(request.Payload, &payload); err != nil || payload == nil {
		return uuid.Nil, errors.New("declaration payload must be a JSON object")
	}
	if err := refuseEmptyKey(payload); err != nil {
		return uuid.Nil, err
	}
	publicAsset := operatorOrigin && request.DeclarationClass == "asset" && requestsNoAssetAuthentication(payload)
	if publicAsset && (request.DeclarationType != dataAssetType || request.Asset != nil || validatePublicDataAsset(payload, request.Payload, engine.assetOrigin) != nil) {
		return uuid.Nil, errDeclarationValidation
	}
	if request.DeclarationID == uuid.Nil && request.DeclarationClass == "asset" && request.Asset == nil && !InlineAssetType(request.DeclarationType) && !publicAsset && origin != "profile_route" {
		return uuid.Nil, errDeclarationValidation
	}
	if nonPublicBetaProgramme(request.DeclarationType, payload) {
		return uuid.Nil, errDeclarationValidation
	}
	if referencesStatusSubscription(request.DeclarationType, payload) {
		return uuid.Nil, ErrStatusSubscriptionDeclarationReserved
	}
	if origin == "operator" && !request.optionalPackage && !request.managedApp && referencesProfileRouteConfiguration(request.DeclarationType, payload) {
		return uuid.Nil, ErrProfileRouteDeclarationReserved
	}

	var scope *mdmboundary.TargetMutationScope
	if len(scopes) == 1 {
		scope = scopes[0]
	} else {
		var err error
		scope, err = lockSaveTargetScope(ctx, tx, request)
		if err != nil {
			return uuid.Nil, err
		}
	}
	if err := scope.Require(tx, request.EnrolmentIDs); err != nil {
		return uuid.Nil, err
	}
	declarationID := request.DeclarationID
	declarationClass := request.DeclarationClass
	var currentPayload []byte
	queries := mdmdb.New(engine.pool).WithTx(tx)
	if declarationID != uuid.Nil {
		if err := queries.LockMDMDeclarationManifest(ctx, pgconv.ZeroToNullUUID(declarationID)); err != nil {
			return uuid.Nil, err
		}
		existingOrigin, err := queries.GetMDMDeclarationOrigin(ctx, pgconv.ZeroToNullUUID(declarationID))
		if errors.Is(err, pgx.ErrNoRows) {
			return uuid.Nil, ErrDeclarationNotFound
		}
		if err != nil {
			return uuid.Nil, err
		}
		if existingOrigin == "status_subscription" {
			return uuid.Nil, ErrStatusSubscriptionDeclarationReserved
		}
		if existingOrigin != origin {
			return uuid.Nil, ErrProfileRouteDeclarationReserved
		}
		existing, err := queries.GetMDMDeclarationByID(ctx, pgconv.ZeroToNullUUID(declarationID))
		if errors.Is(err, pgx.ErrNoRows) {
			return uuid.Nil, ErrDeclarationNotFound
		}
		if err != nil {
			return uuid.Nil, err
		}
		if existing.DeclarationType != request.DeclarationType || existing.Identifier != request.Identifier {
			return uuid.Nil, errors.New("declaration revision identity does not match the persisted declaration")
		}
		declarationClass = existing.DeclarationClass
		currentPayload = existing.Payload
		if declarationClass == "asset" && RequestsPublicDataAsset(declarationClass, request.DeclarationType, currentPayload) != publicAsset {
			return uuid.Nil, errDeclarationValidation
		}
		if request.Asset != nil {
			// A replacement revises the hosted file of a declaration that was
			// created with one; it never turns another declaration into a hosted one.
			var hosted bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM mdm_declaration_assets WHERE declaration_id=$1)`, declarationID).Scan(&hosted); err != nil {
				return uuid.Nil, err
			}
			if !hosted || declarationClass != "asset" {
				return uuid.Nil, errDeclarationValidation
			}
		}
	}
	// The payload to store holds references the request does not. The deadline
	// fingerprint stays that of the request as it was sent.
	fingerprinted := request
	protected := request.protected
	if protected == nil {
		plan, err := planProtected(request.DeclarationType, request.Payload, currentPayload, request.ProtectedValues)
		if err != nil {
			return uuid.Nil, err
		}
		protected = &plan
	}
	request.Payload = protected.payload
	payload = nil
	if err := json.Unmarshal(request.Payload, &payload); err != nil || payload == nil {
		return uuid.Nil, errDeclarationValidation
	}
	var affected []pgtype.UUID
	if declarationID != uuid.Nil {
		var err error
		affected, err = queries.ListMDMDeclarationAssignmentEnrolments(ctx, pgconv.ZeroToNullUUID(declarationID))
		if err != nil {
			return uuid.Nil, err
		}
	}
	assigned := len(affected) > 0
	previouslyAssigned := append([]pgtype.UUID(nil), affected...)
	for _, enrolmentID := range request.EnrolmentIDs {
		if enrolmentID == uuid.Nil {
			return uuid.Nil, errors.New("declaration assignment enrolment is invalid")
		}
		affected = appendUUIDOnce(affected, pgconv.ZeroToNullUUID(enrolmentID))
	}
	if len(affected) == 0 {
		return uuid.Nil, errors.New("declaration requires an affected enrolment")
	}
	ids := make([]uuid.UUID, 0, len(affected))
	for _, id := range affected {
		ids = append(ids, uuid.UUID(id.Bytes))
	}
	if err := scope.Require(tx, ids); err != nil {
		return uuid.Nil, err
	}
	if err := lockEnrolmentManifests(ctx, queries, affected); err != nil {
		return uuid.Nil, err
	}
	// Saving a protected revision assigns it to both the retained and new
	// targets. Only the browser operator path can supply Owner authority.
	if hasProtectedHeaders(request.DeclarationType, request.Payload) {
		if err := requireProtectedAssignment(ctx, tx, request.protectedOwner); err != nil {
			return uuid.Nil, err
		}
	}
	if err := validateDeclarationForEnrolments(ctx, tx, declarationClass, request.DeclarationType, request.Identifier, payload, affected, engine.customPredicatesEnabled); err != nil {
		return uuid.Nil, err
	}
	if err := validateAssetReferenceTypes(ctx, tx, request.DeclarationType, payload); err != nil {
		return uuid.Nil, err
	}
	if request.DeclarationType == serviceConfigurationFilesType {
		if err := validateServiceArchiveReference(ctx, tx, payload); err != nil {
			return uuid.Nil, err
		}
	}
	// Validate the original tokens before storing bytes; rounded maps cannot
	// establish numeric integrity for schema-generated fields.
	if err := validateRawNumbers(request.DeclarationType, request.Payload); err != nil {
		return uuid.Nil, err
	}
	if err := validateManagedAppSource(request.DeclarationType, payload); err != nil {
		return uuid.Nil, err
	}
	// After target validation, so an enrolment-specific refusal keeps priority.
	if err := validateUpdateEnforcementPayload(request.DeclarationType, request.Payload); err != nil {
		return uuid.Nil, err
	}
	// Under the enrolment manifest locks: an assigned device's deadline never
	// moves later silently, and no assigned device, existing or new, ends with
	// two enforcements for the same target.
	if err := guardUpdateDeadline(request.DeclarationType, assigned, currentPayload, request.Payload); err != nil && !errors.Is(err, ErrUpdateDeadlineExtended) {
		return uuid.Nil, err
	}
	var deadlineBefore updateenforcement.State
	deadlineMutation := request.DeclarationType == updateenforcement.DeclarationType || engine.hasDeadlineAcknowledgements()
	if deadlineMutation {
		var err error
		deadlineBefore, err = updateenforcement.Read(ctx, tx, ids)
		if err != nil {
			return uuid.Nil, err
		}
		// An operator can revise a cohort-materialised declaration too. Its
		// current revision is an assigned obligation even if the exact receipt
		// otherwise deduplicates it against the accepted cohort grant.
		if request.DeclarationType == updateenforcement.DeclarationType {
			for _, id := range previouslyAssigned {
				p := updateenforcement.Policy{EnrolmentID: uuid.UUID(id.Bytes).String(), Source: "native/" + declarationID.String(), Payload: currentPayload}
				found := false
				for _, existing := range deadlineBefore.Policies {
					if existing.EnrolmentID == p.EnrolmentID && existing.Source == p.Source {
						found = true
					}
				}
				if !found {
					deadlineBefore.Policies = append(deadlineBefore.Policies, p)
				}
			}
		}
	}
	if err := guardSecondUpdateEnforcement(ctx, tx, declarationID, request.DeclarationType, request.Payload, ids); err != nil {
		return uuid.Nil, err
	}
	if declarationID == uuid.Nil {
		declarationID = uuid.New()
		if origin == "profile_route" || origin == "agent_package" {
			if _, err := tx.Exec(ctx, `INSERT INTO mdm_declarations (id, declaration_class, declaration_type, identifier, origin) VALUES ($1, $2, $3, $4, $5)`, pgconv.ZeroToNullUUID(declarationID), request.DeclarationClass, request.DeclarationType, request.Identifier, origin); err != nil {
				return uuid.Nil, err
			}
		} else if err := queries.CreateMDMDeclaration(ctx, mdmdb.CreateMDMDeclarationParams{
			ID: pgconv.ZeroToNullUUID(declarationID), DeclarationClass: request.DeclarationClass, DeclarationType: request.DeclarationType, Identifier: request.Identifier,
		}); err != nil {
			return uuid.Nil, err
		}
		if err := queries.LockMDMDeclarationManifest(ctx, pgconv.ZeroToNullUUID(declarationID)); err != nil {
			return uuid.Nil, err
		}
		if request.Asset != nil {
			content := request.Asset.Content
			var version pgtype.Int4
			if assetstorage.IsCredential(request.DeclarationType) || request.managedApp && request.DeclarationType == dataAssetType {
				keyVersion, packed, err := engine.hostedAssetCipher.Seal(rand.Reader, declarationID, request.Asset.ContentType, content)
				if err != nil {
					return uuid.Nil, ErrOperatorUnavailable
				}
				content, version = packed, pgtype.Int4{Int32: keyVersion, Valid: true}
			}
			if err := queries.CreateMDMDeclarationAsset(ctx, mdmdb.CreateMDMDeclarationAssetParams{
				DeclarationID: pgconv.ZeroToNullUUID(declarationID), ContentType: request.Asset.ContentType, Content: content, ContentKeyVersion: version,
			}); err != nil {
				return uuid.Nil, err
			}
		}
	}
	for _, enrolmentID := range request.EnrolmentIDs {
		// A named target is a direct assignment, even where an all-devices
		// assignment already delivers this declaration.
		if err := releaseStandingAssignment(ctx, tx, declarationID, enrolmentID); err != nil {
			return uuid.Nil, err
		}
		if err := queries.CreateMDMDeclarationAssignment(ctx, mdmdb.CreateMDMDeclarationAssignmentParams{ID: pgconv.ZeroToNullUUID(uuid.New()), DeclarationID: pgconv.ZeroToNullUUID(declarationID), EnrolmentID: pgconv.ZeroToNullUUID(enrolmentID)}); err != nil {
			return uuid.Nil, err
		}
	}
	if err := storeProtected(ctx, tx, engine.protectedCustody, declarationID, protected.rows); err != nil {
		return uuid.Nil, err
	}
	persistedPayload := append([]byte(nil), request.Payload...)
	// A replacement file is addressed by its revision, so the bytes of every
	// issued revision stay unchanged and a stale fetch still resolves.
	revisionID := uuid.New()
	if declarationClass == "asset" && !InlineAssetType(request.DeclarationType) && !publicAsset && origin != "profile_route" {
		var derivedPayload []byte
		var deriveErr error
		if request.DeclarationID == uuid.Nil {
			derivedPayload, deriveErr = DeriveAssetReferencePayload(request.Payload, engine.assetOrigin, declarationID, request.DeclarationType, request.Asset.ContentType, request.Asset.Content)
		} else if request.Asset != nil {
			derivedPayload, deriveErr = DeriveAssetReferencePayload(request.Payload, engine.assetOrigin, revisionID, request.DeclarationType, request.Asset.ContentType, request.Asset.Content)
		} else {
			derivedPayload, deriveErr = retainAssetReference(ctx, tx, declarationID, request.DeclarationType, request.Payload, currentPayload)
		}
		if deriveErr != nil {
			return uuid.Nil, deriveErr
		}
		if request.managedApp && request.DeclarationType == dataAssetType {
			// A dictionary may contain low-entropy secrets. Do not publish a
			// plaintext fingerprint or length in the declaration history.
			var document map[string]map[string]any
			if json.Unmarshal(derivedPayload, &document) != nil || document["Reference"] == nil {
				return uuid.Nil, errDeclarationValidation
			}
			delete(document["Reference"], "Hash-SHA-256")
			delete(document["Reference"], "Size")
			derivedPayload, deriveErr = json.Marshal(document)
			if deriveErr != nil {
				return uuid.Nil, deriveErr
			}
		}
		persistedPayload = derivedPayload
		var derived map[string]any
		if err := json.Unmarshal(persistedPayload, &derived); err != nil || derived == nil {
			return uuid.Nil, errDeclarationValidation
		}
		if err := validateDeclarationForEnrolments(ctx, tx, declarationClass, request.DeclarationType, request.Identifier, derived, affected, engine.customPredicatesEnabled); err != nil {
			return uuid.Nil, err
		}
	}
	if request.DisplayName != "" {
		if err := setDeclarationDisplayName(ctx, tx, declarationID, request.DisplayName); err != nil {
			return uuid.Nil, err
		}
	}
	reuseRevision := false
	// Removing a protected header can return to a payload the declaration held
	// before. That revision is selected again, so a credential can always be
	// taken off.
	if origin == "profile_route" || protected.removes || request.managedApp && request.DeclarationID != uuid.Nil {
		err := tx.QueryRow(ctx, `SELECT id FROM mdm_declaration_revisions WHERE declaration_id=$1 AND payload=$2::jsonb`, declarationID, persistedPayload).Scan(&revisionID)
		if err == nil {
			reuseRevision = true
		} else if !errors.Is(err, pgx.ErrNoRows) {
			return uuid.Nil, err
		}
	}
	if request.restore != nil {
		if err := copyRestoredDeclarationRevision(ctx, tx, request.restore, declarationID, revisionID, request.Actor, persistedPayload, false); err != nil {
			return uuid.Nil, err
		}
	} else if !reuseRevision {
		if request.Actor != uuid.Nil {
			if err := insertOperatorRevision(ctx, tx, revisionID, declarationID, persistedPayload, request.Actor); err != nil {
				return uuid.Nil, err
			}
		} else if _, err := queries.CreateMDMDeclarationRevision(ctx, mdmdb.CreateMDMDeclarationRevisionParams{ID: pgconv.ZeroToNullUUID(revisionID), DeclarationID: pgconv.ZeroToNullUUID(declarationID), Payload: persistedPayload}); err != nil {
			return uuid.Nil, err
		}
	}
	if request.Asset != nil && request.DeclarationID != uuid.Nil {
		if err := engine.insertAssetRevision(ctx, tx, revisionID, declarationID, request.DeclarationType, request.Asset); err != nil {
			return uuid.Nil, err
		}
	}
	updated, err := queries.SetMDMDeclarationCurrentRevision(ctx, mdmdb.SetMDMDeclarationCurrentRevisionParams{DeclarationID: pgconv.ZeroToNullUUID(declarationID), RevisionID: pgconv.ZeroToNullUUID(revisionID)})
	if err != nil {
		return uuid.Nil, err
	}
	if updated != 1 {
		return uuid.Nil, errors.New("declaration revision was not selected")
	}
	for _, enrolmentID := range affected {
		if request.deferredManifests != nil {
			*request.deferredManifests = appendUUIDOnce(*request.deferredManifests, enrolmentID)
			continue
		}
		if err := recomputeManifest(ctx, queries, enrolmentID, engine.statusSubscriptionsEnabled); err != nil {
			return uuid.Nil, err
		}
	}
	if deadlineMutation {
		if err := engine.finishDeadlineMutation(ctx, tx, deadlineBefore, ids, DeadlineSaveFingerprint(fingerprinted, engine.deadlineKey())); err != nil {
			return uuid.Nil, err
		}
	}
	return declarationID, nil
}

// insertAssetRevision stores the file of a replacement revision. Credential
// bytes are sealed under the revision, never the declaration, so rotating one
// leaves the previous revision's ciphertext and key binding untouched.
func (engine *PostgresEngine) insertAssetRevision(ctx context.Context, tx pgx.Tx, revisionID, declarationID uuid.UUID, declarationType string, asset *AssetInput) error {
	content := asset.Content
	var version pgtype.Int4
	if assetstorage.IsCredential(declarationType) {
		keyVersion, packed, err := engine.hostedAssetCipher.Seal(rand.Reader, revisionID, asset.ContentType, content)
		if err != nil {
			return ErrOperatorUnavailable
		}
		content, version = packed, pgtype.Int4{Int32: keyVersion, Valid: true}
	}
	_, err := tx.Exec(ctx, `INSERT INTO mdm_declaration_asset_revisions (
    revision_id, declaration_id, content_type, content, content_length, content_sha256, content_key_version
) VALUES ($1, $2, $3, $4::bytea, octet_length($4::bytea), sha256($4::bytea), $5)`,
		revisionID, declarationID, asset.ContentType, content, version)
	return err
}

// A metadata edit preserves the locator, media type and authentication without
// opening the hosted file. It never copies historical credential verifiers into
// a new revision or mutates the revision they came from.
func retainAssetReference(ctx context.Context, tx pgx.Tx, id uuid.UUID, declarationType string, proposed, current []byte) ([]byte, error) {
	var exists bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM mdm_declaration_assets WHERE declaration_id=$1)`, id).Scan(&exists); err != nil {
		return nil, err
	}
	if !exists {
		return nil, errDeclarationValidation
	}
	var request, previous map[string]json.RawMessage
	if json.Unmarshal(proposed, &request) != nil || request == nil || json.Unmarshal(current, &previous) != nil ||
		len(previous["Reference"]) == 0 || len(previous["Authentication"]) == 0 {
		return nil, errDeclarationValidation
	}
	if _, supplied := request["Reference"]; supplied {
		return nil, errDeclarationValidation
	}
	reference := previous["Reference"]
	if assetstorage.IsCredential(declarationType) {
		var fields map[string]json.RawMessage
		if json.Unmarshal(reference, &fields) != nil || fields == nil {
			return nil, errDeclarationValidation
		}
		delete(fields, "Size")
		delete(fields, "Hash-SHA-256")
		var err error
		reference, err = json.Marshal(fields)
		if err != nil {
			return nil, errDeclarationValidation
		}
	}
	request["Reference"] = reference
	request["Authentication"] = previous["Authentication"]
	return json.Marshal(request)
}

// Discovery is nonlocking; the declaration suffix must recheck fixed coverage.
func lockSaveTargetScope(ctx context.Context, tx pgx.Tx, request SaveRequest) (*mdmboundary.TargetMutationScope, error) {
	ids := append([]uuid.UUID(nil), request.EnrolmentIDs...)
	if request.DeclarationID != uuid.Nil {
		assigned, err := mdmdb.New(tx).ListMDMDeclarationAssignmentEnrolments(ctx, pgconv.ZeroToNullUUID(request.DeclarationID))
		if err != nil {
			return nil, err
		}
		for _, id := range assigned {
			ids = append(ids, uuid.UUID(id.Bytes))
		}
	}
	return mdmboundary.LockTargetMutationScope(ctx, tx, mdmboundary.TargetMutationPlan{EnrolmentIDs: ids})
}

func requireTargetScope(ctx context.Context, tx pgx.Tx, id uuid.UUID, scopes []*mdmboundary.TargetMutationScope) error {
	if len(scopes) == 1 {
		return scopes[0].Require(tx, []uuid.UUID{id})
	}
	_, err := mdmboundary.LockTargetMutationScope(ctx, tx, mdmboundary.TargetMutationPlan{EnrolmentIDs: []uuid.UUID{id}})
	return err
}

// Assign adds an enrolment assignment and refreshes the persisted manifest in
// the same transaction. A second software update enforcement on the device is
// refused.
func (engine *PostgresEngine) Assign(ctx context.Context, declarationID, enrolmentID uuid.UUID) error {
	if engine == nil || engine.pool == nil || declarationID == uuid.Nil || enrolmentID == uuid.Nil {
		return errors.New("declaration assignment is invalid")
	}
	return storepkg.WithTx(ctx, engine.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		// An enforce-latest source is assigned only by its cohort publication.
		if reserved, err := CohortUpdateSourceReservedTx(ctx, tx, declarationID); err != nil || reserved {
			return errors.Join(err, ErrCohortUpdateSourceReserved)
		}
		return engine.assignTx(ctx, tx, declarationID, enrolmentID, nil)
	})
}

func (engine *PostgresEngine) assignTx(ctx context.Context, tx pgx.Tx, declarationID, enrolmentID uuid.UUID, who *operatorActor, scopes ...*mdmboundary.TargetMutationScope) error {
	_, err := engine.assignTxWithReceiptClass(ctx, tx, declarationID, enrolmentID, who, scopes...)
	return err
}

// assignTxWithReceiptClass reports the class only when the assignment succeeds,
// using the same locked revision that was checked for protected authority.
func (engine *PostgresEngine) assignTxWithReceiptClass(ctx context.Context, tx pgx.Tx, declarationID, enrolmentID uuid.UUID, who *operatorActor, scopes ...*mdmboundary.TargetMutationScope) (assignmentReceiptClass, error) {
	if engine == nil || engine.pool == nil || tx == nil || declarationID == uuid.Nil || enrolmentID == uuid.Nil {
		return assignmentReceiptUnknown, errors.New("declaration assignment is invalid")
	}
	if err := requireTargetScope(ctx, tx, enrolmentID, scopes); err != nil {
		return assignmentReceiptUnknown, err
	}
	queries := mdmdb.New(engine.pool).WithTx(tx)
	if err := queries.LockMDMDeclarationManifest(ctx, pgconv.ZeroToNullUUID(declarationID)); err != nil {
		return assignmentReceiptUnknown, err
	}
	origin, err := queries.GetMDMDeclarationOrigin(ctx, pgconv.ZeroToNullUUID(declarationID))
	if errors.Is(err, pgx.ErrNoRows) {
		return assignmentReceiptUnknown, ErrDeclarationNotFound
	}
	if err != nil {
		return assignmentReceiptUnknown, err
	}
	if origin == "profile_route" {
		return assignmentReceiptUnknown, ErrProfileRouteDeclarationReserved
	}
	if origin == "agent_package" {
		return assignmentReceiptUnknown, ErrAgentPackageReserved
	}
	if err := lockEnrolmentManifests(ctx, queries, []pgtype.UUID{pgconv.ZeroToNullUUID(enrolmentID)}); err != nil {
		return assignmentReceiptUnknown, err
	}
	if origin == "status_subscription" {
		return assignmentReceiptUnknown, ErrStatusSubscriptionDeclarationReserved
	}
	declaration, err := queries.GetMDMDeclarationByID(ctx, pgconv.ZeroToNullUUID(declarationID))
	if errors.Is(err, pgx.ErrNoRows) {
		return assignmentReceiptUnknown, ErrDeclarationNotFound
	}
	if err != nil {
		return assignmentReceiptUnknown, err
	}
	if serverOwnedPair(declaration.Identifier) {
		return assignmentReceiptUnknown, ErrProfileRouteDeclarationReserved
	}
	class := assignmentReceiptOrdinary
	if hasProtectedHeaders(declaration.DeclarationType, declaration.Payload) {
		if err := requireProtectedAssignment(ctx, tx, who); err != nil {
			return assignmentReceiptUnknown, err
		}
		class = assignmentReceiptProtected
	}
	payload, err := decodeDeclarationPayload(declaration.Payload)
	if err != nil {
		return assignmentReceiptUnknown, err
	}
	if nonPublicBetaProgramme(declaration.DeclarationType, payload) {
		return assignmentReceiptUnknown, errDeclarationValidation
	}
	if referencesStatusSubscription(declaration.DeclarationType, payload) {
		return assignmentReceiptUnknown, ErrStatusSubscriptionDeclarationReserved
	}
	if reservedServerCapabilities(declaration.DeclarationType, declaration.Identifier) {
		return assignmentReceiptUnknown, ErrServerCapabilitiesReserved
	}
	if referencesProfileRouteConfiguration(declaration.DeclarationType, payload) {
		return assignmentReceiptUnknown, ErrProfileRouteDeclarationReserved
	}
	if err := validateDeclarationForManifestTargets(ctx, tx, declaration.DeclarationClass, declaration.DeclarationType, declaration.Identifier, payload, []pgtype.UUID{pgconv.ZeroToNullUUID(enrolmentID)}, engine.customPredicatesEnabled); err != nil {
		return assignmentReceiptUnknown, storedPayloadRefusal(declaration.Identifier, err)
	}
	if err := validateRawNumbers(declaration.DeclarationType, declaration.Payload); err != nil {
		return assignmentReceiptUnknown, storedPayloadRefusal(declaration.Identifier, err)
	}
	if err := validateManagedAppSource(declaration.DeclarationType, payload); err != nil {
		return assignmentReceiptUnknown, storedPayloadRefusal(declaration.Identifier, err)
	}
	if err := guardSecondUpdateEnforcement(ctx, tx, declarationID, declaration.DeclarationType, declaration.Payload, []uuid.UUID{enrolmentID}); err != nil {
		return assignmentReceiptUnknown, err
	}
	var deadlineBefore updateenforcement.State
	deadlineMutation := declaration.DeclarationType == updateenforcement.DeclarationType || engine.hasDeadlineAcknowledgements()
	if deadlineMutation {
		deadlineBefore, err = updateenforcement.Read(ctx, tx, []uuid.UUID{enrolmentID})
		if err != nil {
			return assignmentReceiptUnknown, err
		}
	}
	// A direct assignment takes over a row an all-devices assignment holds,
	// rather than leaving the fleet claim as its owner.
	if err := releaseStandingAssignment(ctx, tx, declarationID, enrolmentID); err != nil {
		return assignmentReceiptUnknown, err
	}
	if err := queries.CreateMDMDeclarationAssignment(ctx, mdmdb.CreateMDMDeclarationAssignmentParams{ID: pgconv.ZeroToNullUUID(uuid.New()), DeclarationID: pgconv.ZeroToNullUUID(declarationID), EnrolmentID: pgconv.ZeroToNullUUID(enrolmentID)}); err != nil {
		return assignmentReceiptUnknown, err
	}
	if deadlineMutation {
		if err := engine.finishDeadlineMutation(ctx, tx, deadlineBefore, []uuid.UUID{enrolmentID}, DeadlineAssignmentFingerprint("assign", declarationID, enrolmentID, engine.deadlineKey())); err != nil {
			return assignmentReceiptUnknown, err
		}
	}
	if err := recomputeManifest(ctx, queries, pgconv.ZeroToNullUUID(enrolmentID), engine.statusSubscriptionsEnabled); err != nil {
		return assignmentReceiptUnknown, err
	}
	return class, nil
}

// Unassign removes an enrolment assignment and refreshes its persisted
// manifest in the same transaction.
func (engine *PostgresEngine) Unassign(ctx context.Context, declarationID, enrolmentID uuid.UUID) error {
	if engine == nil || engine.pool == nil || declarationID == uuid.Nil || enrolmentID == uuid.Nil {
		return errors.New("declaration assignment is invalid")
	}
	return storepkg.WithTx(ctx, engine.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		// An enforce-latest source is assigned only by its cohort publication.
		if reserved, err := CohortUpdateSourceReservedTx(ctx, tx, declarationID); err != nil || reserved {
			return errors.Join(err, ErrCohortUpdateSourceReserved)
		}
		return engine.unassignTx(ctx, tx, declarationID, enrolmentID, false)
	})
}

// UnassignProfileRouteLegacyTx removes the assignment for a route-owned
// legacy declaration and recomputes the manifest in the caller's transaction.
// Generic operator mutation remains unable to touch this origin.
func (engine *PostgresEngine) UnassignProfileRouteLegacyTx(ctx context.Context, tx pgx.Tx, scope *mdmboundary.TargetMutationScope, declarationID, enrolmentID uuid.UUID) error {
	if err := scope.Require(tx, []uuid.UUID{enrolmentID}); err != nil {
		return err
	}
	if engine == nil || engine.pool == nil || tx == nil || declarationID == uuid.Nil || enrolmentID == uuid.Nil {
		return ErrProfileRouteDeclarationReserved
	}
	queries := mdmdb.New(engine.pool).WithTx(tx)
	if err := queries.LockMDMDeclarationManifest(ctx, pgconv.ZeroToNullUUID(declarationID)); err != nil {
		return err
	}
	origin, err := queries.GetMDMDeclarationOrigin(ctx, pgconv.ZeroToNullUUID(declarationID))
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrDeclarationNotFound
	}
	if err != nil {
		return err
	}
	if origin != "profile_route" {
		return ErrProfileRouteDeclarationReserved
	}
	if err := lockEnrolmentManifests(ctx, queries, []pgtype.UUID{pgconv.ZeroToNullUUID(enrolmentID)}); err != nil {
		return err
	}
	var configurationIdentifier string
	if err := tx.QueryRow(ctx, `SELECT identifier FROM mdm_declarations WHERE id=$1 AND declaration_type IN ('com.apple.configuration.legacy','com.apple.configuration.legacy.interactive')`, declarationID).Scan(&configurationIdentifier); err != nil {
		return err
	}
	// The activation is withdrawn first. Older assignments from before this
	// chain existed may have no activation, and must still be withdrawable.
	if _, err := tx.Exec(ctx, `DELETE FROM mdm_declaration_assignments assigned USING mdm_declarations activation WHERE assigned.declaration_id=activation.id AND assigned.enrolment_id=$1 AND activation.identifier=$2 AND activation.origin='profile_route' AND activation.declaration_type='com.apple.activation.simple'`, enrolmentID, ProfileRouteActivationIdentifier(configurationIdentifier)); err != nil {
		return err
	}
	if err := detachProfileAsset(ctx, tx, enrolmentID, configurationIdentifier); err != nil {
		return err
	}
	removed, err := queries.DeleteMDMDeclarationAssignment(ctx, mdmdb.DeleteMDMDeclarationAssignmentParams{DeclarationID: pgconv.ZeroToNullUUID(declarationID), EnrolmentID: pgconv.ZeroToNullUUID(enrolmentID)})
	if err != nil {
		return err
	}
	if removed != 1 {
		return ErrDeclarationNotFound
	}
	return recomputeManifest(ctx, queries, pgconv.ZeroToNullUUID(enrolmentID), engine.statusSubscriptionsEnabled)
}

// unassignTx removes one assignment. A direct caller passes cohortOwner false and
// is refused an assignment the cohort owns; only the cohort's own primitive
// passes true.
func (engine *PostgresEngine) unassignTx(ctx context.Context, tx pgx.Tx, declarationID, enrolmentID uuid.UUID, cohortOwner bool, scopes ...*mdmboundary.TargetMutationScope) error {
	if engine == nil || engine.pool == nil || tx == nil || declarationID == uuid.Nil || enrolmentID == uuid.Nil {
		return errors.New("declaration assignment is invalid")
	}
	if err := requireTargetScope(ctx, tx, enrolmentID, scopes); err != nil {
		return err
	}
	queries := mdmdb.New(engine.pool).WithTx(tx)
	if err := queries.LockMDMDeclarationManifest(ctx, pgconv.ZeroToNullUUID(declarationID)); err != nil {
		return err
	}
	origin, err := queries.GetMDMDeclarationOrigin(ctx, pgconv.ZeroToNullUUID(declarationID))
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrDeclarationNotFound
	}
	if err != nil {
		return err
	}
	if origin == "status_subscription" {
		return ErrStatusSubscriptionDeclarationReserved
	}
	if origin == "profile_route" {
		return ErrProfileRouteDeclarationReserved
	}
	if origin == "agent_package" {
		return ErrAgentPackageReserved
	}
	if err := lockEnrolmentManifests(ctx, queries, []pgtype.UUID{pgconv.ZeroToNullUUID(enrolmentID)}); err != nil {
		return err
	}
	if !cohortOwner {
		if err := refuseCohortOwnedAssignment(ctx, tx, declarationID, enrolmentID); err != nil {
			return err
		}
		if err := refuseStandingOwnedAssignment(ctx, tx, declarationID, enrolmentID); err != nil {
			return err
		}
	}
	var kind, identifier string
	if err := tx.QueryRow(ctx, `SELECT declaration_type, identifier FROM mdm_declarations WHERE id=$1`, declarationID).Scan(&kind, &identifier); err != nil {
		return err
	}
	if serverOwnedPair(identifier) {
		return ErrProfileRouteDeclarationReserved
	}
	deadlineMutation := kind == updateenforcement.DeclarationType || engine.hasDeadlineAcknowledgements()
	var deadlineBefore updateenforcement.State
	if deadlineMutation {
		deadlineBefore, err = updateenforcement.Read(ctx, tx, []uuid.UUID{enrolmentID})
		if err != nil {
			return err
		}
	}
	removed, err := queries.DeleteMDMDeclarationAssignment(ctx, mdmdb.DeleteMDMDeclarationAssignmentParams{DeclarationID: pgconv.ZeroToNullUUID(declarationID), EnrolmentID: pgconv.ZeroToNullUUID(enrolmentID)})
	if err != nil {
		return err
	}
	if removed != 1 {
		return ErrDeclarationNotFound
	}
	if deadlineMutation {
		if err := engine.finishDeadlineMutation(ctx, tx, deadlineBefore, []uuid.UUID{enrolmentID}, DeadlineAssignmentFingerprint("unassign", declarationID, enrolmentID, engine.deadlineKey())); err != nil {
			return err
		}
	}
	return recomputeManifest(ctx, queries, pgconv.ZeroToNullUUID(enrolmentID), engine.statusSubscriptionsEnabled)
}

// Enable marks an enrolment as declarative and persists its manifest without
// relying on a later read to create it.
func (engine *PostgresEngine) Enable(ctx context.Context, enrolmentID uuid.UUID, enabledBy string) error {
	if engine == nil || engine.pool == nil || enrolmentID == uuid.Nil || enabledBy == "" {
		return errors.New("declarative enable request is invalid")
	}
	return storepkg.WithTx(ctx, engine.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		if err := engine.storeEnabledManifest(ctx, tx, enrolmentID, enabledBy); err != nil {
			return err
		}
		return settleMissedEvaluation(ctx, mdmdb.New(tx), pgconv.ZeroToNullUUID(enrolmentID))
	})
}

// storeEnabledManifest leaves settlement to the caller, which may queue an
// explicit command for the final manifest first.
func (engine *PostgresEngine) storeEnabledManifest(ctx context.Context, tx pgx.Tx, enrolmentID uuid.UUID, enabledBy string, scopes ...*mdmboundary.TargetMutationScope) error {
	if engine == nil || engine.pool == nil || tx == nil || enrolmentID == uuid.Nil || enabledBy == "" {
		return errors.New("declarative enable request is invalid")
	}
	if err := requireTargetScope(ctx, tx, enrolmentID, scopes); err != nil {
		return err
	}
	queries := mdmdb.New(engine.pool).WithTx(tx)
	target, err := validationtarget.Read(ctx, queries, enrolmentID)
	if err != nil {
		return err
	}
	if err := schema.ValidateTarget(target); err != nil {
		return err
	}
	if err := lockEnrolmentManifests(ctx, queries, []pgtype.UUID{pgconv.ZeroToNullUUID(enrolmentID)}); err != nil {
		return err
	}
	declarations, err := queries.ListMDMDeclarationValidationRows(ctx, pgconv.ZeroToNullUUID(enrolmentID))
	if err != nil {
		return err
	}
	for _, declaration := range declarations {
		payload, err := decodeDeclarationPayload(declaration.Payload)
		if err != nil {
			return err
		}
		payload = storedPayloadForValidation(declaration.DeclarationType, payload)
		if err := validateDeclarationForEnrolments(ctx, tx, declaration.DeclarationClass, declaration.DeclarationType, declaration.Identifier, payload, []pgtype.UUID{pgconv.ZeroToNullUUID(enrolmentID)}, engine.customPredicatesEnabled); err != nil {
			return storedPayloadRefusal(declaration.Identifier, err)
		}
		if err := validateRawNumbers(declaration.DeclarationType, declaration.Payload); err != nil {
			return storedPayloadRefusal(declaration.Identifier, err)
		}
	}
	if err := queries.InsertMDMEnrolmentDeclarativeState(ctx, mdmdb.InsertMDMEnrolmentDeclarativeStateParams{EnrolmentID: pgconv.ZeroToNullUUID(enrolmentID), EnabledBy: enabledBy}); err != nil {
		return err
	}
	return storeManifest(ctx, queries, pgconv.ZeroToNullUUID(enrolmentID), engine.statusSubscriptionsEnabled)
}

func validateSave(declarationClass, declarationType, identifier string, payload map[string]any, target schema.Target, customPredicatesEnabled bool) error {
	if identifier == "" || strings.IndexFunc(identifier, func(value rune) bool {
		return value <= 0x1f || value == 0x7f
	}) >= 0 {
		return fmt.Errorf("%w: declaration identifier contains a forbidden control character", errDeclarationValidation)
	}
	if err := schema.Validate(schema.FamilyDeclaration, declarationType, target); err != nil {
		return fmt.Errorf("%w: validate declaration: %w", errDeclarationValidation, err)
	}
	if !declarationTypeMatchesClass(declarationClass, declarationType) {
		return fmt.Errorf("%w: declaration type %q does not match declaration class %q", errDeclarationValidation, declarationType, declarationClass)
	}
	for key := range payload {
		if key == "" {
			continue // refuseEmptyKey judges a new payload; a stored one stands.
		}
		if err := schema.ValidateDeclarationKey(declarationType, key, target); err != nil {
			return fmt.Errorf("%w: validate declaration key %q: %w", errDeclarationValidation, key, err)
		}
	}
	if err := validateNestedKeySupport(declarationType, payload, target); err != nil {
		return fmt.Errorf("%w: validate nested declaration keys: %w", errDeclarationValidation, err)
	}
	if err := schema.ValidateDeclarationPayload(declarationType, payload, target, serverDerivedKeys(declarationClass, declarationType)...); err != nil {
		if declarationType == updateenforcement.DeclarationType {
			err = errors.Join(ErrUpdateEnforcementInvalid, err)
		}
		return fmt.Errorf("%w: validate declaration payload: %w", errDeclarationValidation, err)
	}
	if declarationType == extensibleSSOType {
		if err := validateExtensibleSSO(payload, target); err != nil {
			return fmt.Errorf("%w: validate extensible SSO payload: %w", errDeclarationValidation, err)
		}
	}
	if declarationType == appSettingsType {
		if err := validateAppSettings(payload, target); err != nil {
			return fmt.Errorf("%w: validate app.settings payload: %w", errDeclarationValidation, err)
		}
	}
	if err := ValidatePredicate(declarationType, payload, target, customPredicatesEnabled); err != nil {
		return fmt.Errorf("%w: %w", errDeclarationValidation, err)
	}
	return nil
}

// refuseEmptyKey refuses a new payload with an empty top-level key. It is not
// part of validateSave, which also judges stored payloads: one stored before this
// rule must not stop its channel being enabled or its declaration assigned.
func refuseEmptyKey(payload map[string]any) error {
	if _, found := payload[""]; found {
		return fmt.Errorf("%w: declaration payload has an empty key", errDeclarationValidation)
	}
	return nil
}

// storedPayloadForValidation preserves the existing allowance for a retained
// empty top-level key when validating Organisation Information. Only validation
// sees this copy; the stored and served payload is unchanged.
func storedPayloadForValidation(declarationType string, payload map[string]any) map[string]any {
	if _, hasEmptyKey := payload[""]; hasEmptyKey && declarationType == "com.apple.management.organization-info" {
		payload = maps.Clone(payload)
		delete(payload, "")
	}
	return payload
}

func decodeDeclarationPayload(raw []byte) (map[string]any, error) {
	var payload map[string]any
	if err := json.Unmarshal(raw, &payload); err != nil || payload == nil {
		return nil, errors.New("declaration payload must be a JSON object")
	}
	return payload, nil
}

func referencesProfileRouteConfiguration(declarationType string, payload map[string]any) bool {
	if declarationType != "com.apple.activation.simple" {
		return false
	}
	configurations, _ := payload["StandardConfigurations"].([]any)
	for _, configuration := range configurations {
		if identifier, ok := configuration.(string); ok && (strings.HasPrefix(identifier, "com.brewmdm.profile.") || strings.HasPrefix(identifier, "com.brewmdm.layer.") || strings.HasPrefix(identifier, "app.brewmdm.")) {
			return true
		}
	}
	return false
}

func validateDeclarationForEnrolments(ctx context.Context, tx pgx.Tx, declarationClass, declarationType, identifier string, payload map[string]any, enrolmentIDs []pgtype.UUID, customPredicatesEnabled bool) error {
	queries := mdmdb.New(tx)
	for _, enrolmentID := range enrolmentIDs {
		targetRow, err := queries.GetMDMDeclarationValidationTarget(ctx, enrolmentID)
		if err != nil {
			return fmt.Errorf("load declaration validation target: %w", err)
		}
		target, err := validationtarget.Read(ctx, queries, uuid.UUID(enrolmentID.Bytes))
		if err != nil {
			return err
		}
		if !targetRow.Enrollment.Valid {
			obs.RecordDeclarationEnrollmentValidationRefusal(ctx)
			if err := validateSave(declarationClass, declarationType, identifier, payload, target, customPredicatesEnabled); errors.Is(err, schema.ErrKnownSupervisionRequired) {
				return err
			}
			return fmt.Errorf("%w: declaration validation enrollment axis is unavailable", errDeclarationValidation)
		}
		if err := validateSave(declarationClass, declarationType, identifier, payload, target, customPredicatesEnabled); err != nil {
			return err
		}
		if err := validateSinglePlatformSSO(ctx, tx, enrolmentID, target, declarationType, identifier, payload); err != nil {
			return err
		}
	}
	return nil
}

func validateDeclarationForManifestTargets(ctx context.Context, tx pgx.Tx, declarationClass, declarationType, identifier string, payload map[string]any, enrolmentIDs []pgtype.UUID, customPredicatesEnabled bool) error {
	payload = storedPayloadForValidation(declarationType, payload)
	queries := mdmdb.New(tx)
	for _, enrolmentID := range enrolmentIDs {
		targetRow, err := queries.GetMDMDeclarationManifestTarget(ctx, enrolmentID)
		if err != nil {
			return fmt.Errorf("load declaration manifest target: %w", err)
		}
		target, err := validationtarget.Read(ctx, queries, uuid.UUID(enrolmentID.Bytes))
		if err != nil {
			return err
		}
		if err := validateDeclarationForManifestTarget(ctx, tx, declarationClass, declarationType, identifier, payload, enrolmentID, targetRow.Enrollment.Valid, target, customPredicatesEnabled); err != nil {
			return err
		}
	}
	return nil
}

func validateDeclarationForManifestTarget(ctx context.Context, tx pgx.Tx, declarationClass, declarationType, identifier string, payload map[string]any, enrolmentID pgtype.UUID, axisKnown bool, target schema.Target, customPredicatesEnabled bool) error {
	if !axisKnown {
		if err := validateSave(declarationClass, declarationType, identifier, payload, target, customPredicatesEnabled); errors.Is(err, schema.ErrKnownSupervisionRequired) {
			return err
		}
		return fmt.Errorf("%w: declaration validation enrollment axis is unavailable", errDeclarationValidation)
	}
	if err := validateSave(declarationClass, declarationType, identifier, payload, target, customPredicatesEnabled); err != nil {
		return err
	}
	return validateSinglePlatformSSO(ctx, tx, enrolmentID, target, declarationType, identifier, payload)
}

// recomputeManifest evaluates and stores the manifest for a write or the sweep.
// Its success settles an earlier evaluation the enrolment missed.
func recomputeManifest(ctx context.Context, queries *mdmdb.Queries, enrolmentID pgtype.UUID, statusSubscriptionsEnabled ...bool) error {
	if err := storeManifest(ctx, queries, enrolmentID, statusSubscriptionsEnabled...); err != nil {
		return err
	}
	return settleMissedEvaluation(ctx, queries, enrolmentID)
}

// storeManifest evaluates and stores the manifest, and leaves a recorded
// failure to evaluate it as it is.
func storeManifest(ctx context.Context, queries *mdmdb.Queries, enrolmentID pgtype.UUID, statusSubscriptionsEnabled ...bool) error {
	_, err := storeManifestWith(ctx, queries, enrolmentID, true, statusSubscriptionsEnabled...)
	return err
}

// storeManifestWith is storeManifest that first brings the enrolment's
// all-devices declaration rows up to date when reconcileStanding is set, and
// reports whether that changed them. Status ingestion queues no command, so it
// leaves them to the sweep, which owes the device a sync when they change.
func storeManifestWith(ctx context.Context, queries *mdmdb.Queries, enrolmentID pgtype.UUID, reconcileStanding bool, statusSubscriptionsEnabled ...bool) (bool, error) {
	standingChanged := false
	if reconcileStanding {
		var err error
		if standingChanged, err = reconcileStandingDeclarations(ctx, queries, enrolmentID); err != nil {
			return false, err
		}
	}
	return standingChanged, evaluateManifest(ctx, queries, enrolmentID, statusSubscriptionsEnabled...)
}

func evaluateManifest(ctx context.Context, queries *mdmdb.Queries, enrolmentID pgtype.UUID, statusSubscriptionsEnabled ...bool) error {
	basis, err := readEligibility(ctx, queries, enrolmentID)
	if err != nil {
		return err
	}
	return evaluateManifestWithBasis(ctx, queries, enrolmentID, basis, "", statusSubscriptionsEnabled...)
}

// The sweep already read the token under the manifest lock. Other callers
// pass an empty token and let the store resolve the previous generation.
func evaluateManifestWithBasis(ctx context.Context, queries *mdmdb.Queries, enrolmentID pgtype.UUID, basis eligibility, storedToken string, statusSubscriptionsEnabled ...bool) error {
	if !basis.capabilities.Known {
		// A missing report is not a withdrawal. Keep only exact revisions
		// from the last list which are still assigned and target-eligible.
		basis.listed = &Manifest{}
		stored, err := queries.GetMDMEnrolmentDeclarationManifest(ctx, enrolmentID)
		if err == nil {
			if err := json.Unmarshal(stored.Manifest, basis.listed); err != nil {
				return err
			}
		} else if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		basis.anyCapability = true
		active, err := queries.GetMDMStatusSubscriptionEligibility(ctx, enrolmentID)
		if err != nil {
			return err
		}
		if active.Valid && active.Bool {
			basis.serverCapabilities, err = listedServerCapabilities(ctx, queries, enrolmentID)
			if err != nil {
				return err
			}
			if row := basis.serverCapabilities; row != nil {
				kept, err := basis.judge([]mdmdb.GetMDMDeclarativeManifestRow{*row})
				if err != nil || len(kept) == 0 {
					basis.serverCapabilities = nil
				}
			}
		} else if len(statusSubscriptionsEnabled) == 1 && statusSubscriptionsEnabled[0] {
			if err := queries.WithdrawMDMStatusSubscriptionAssignments(ctx, enrolmentID); err != nil {
				return err
			}
		}
	} else if len(statusSubscriptionsEnabled) == 1 && statusSubscriptionsEnabled[0] {
		if err := reconcileStatusSubscriptions(ctx, queries, enrolmentID, basis); err != nil {
			return err
		}
	}
	eligible, err := eligibleRows(ctx, queries, enrolmentID, basis)
	if err != nil {
		return err
	}
	manifest, err := manifestFromRows(eligible)
	if err != nil {
		return err
	}
	if manifest.DeclarationsToken == storedToken {
		return nil
	}
	encoded, err := json.Marshal(manifest)
	if err != nil {
		return fmt.Errorf("encode declarative manifest: %w", err)
	}
	_, err = queries.UpsertMDMEnrolmentDeclarationManifest(ctx, mdmdb.UpsertMDMEnrolmentDeclarationManifestParams{
		EnrolmentID: enrolmentID, DeclarationsToken: manifest.DeclarationsToken, Manifest: encoded, ManifestGeneration: 1,
	})
	return err
}

// clearMissedEvaluation clears the record that an evaluation of the manifest
// failed or was given up, and reports whether the device's current
// authentication generation had one.
func clearMissedEvaluation(ctx context.Context, queries *mdmdb.Queries, enrolmentID pgtype.UUID) (bool, error) {
	current, err := queries.ClearMDMDeclarationStatusManifestRecomputeFailure(ctx, enrolmentID)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	return current, err
}

// settleMissedEvaluation clears that record and, in the same transaction, asks
// the device to synchronise: while the record stood the device may have been
// answered from the manifest before this one, and nothing else tells it to ask
// again.
func settleMissedEvaluation(ctx context.Context, queries *mdmdb.Queries, enrolmentID pgtype.UUID) error {
	missed, err := clearMissedEvaluation(ctx, queries, enrolmentID)
	if err != nil {
		return err
	}
	return queueManifestSync(ctx, queries, enrolmentID, missed)
}

// errEligibilityUnavailable means what an enrolment may be served cannot be
// judged now: its operating system version or enrolment axis is not known, it
// has not reported its capabilities in this authentication generation (reads
// only), or no assigned type is in the pinned schema. It is not a verdict on any
// declaration.
var errEligibilityUnavailable = errors.New("declaration eligibility is unavailable")

// eligibility is what one enrolment's assigned declarations are judged against.
type eligibility struct {
	// serverCapabilities is the derived server-capabilities row, nil where the
	// enrolment is not served one. While serverCapabilitiesUnjudged says why it
	// cannot be judged, it is the row the last evaluated manifest lists.
	serverCapabilities         *mdmdb.GetMDMDeclarativeManifestRow
	serverCapabilitiesUnjudged error

	capabilities ClientCapabilities
	target       schema.Target
	// anyCapability skips the client's advertisement, for a device read that has
	// none to judge by. A write never sets it.
	anyCapability bool
	// listed limits pre-report writes to the exact previously served revisions.
	listed *Manifest
}

func readEligibility(ctx context.Context, queries *mdmdb.Queries, enrolmentID pgtype.UUID) (eligibility, error) {
	target, err := queries.GetMDMDeclarationManifestTarget(ctx, enrolmentID)
	if err != nil {
		return eligibility{}, err
	}
	rawCapabilities, err := queries.GetMDMEnrolmentDeclarativeCapabilities(ctx, enrolmentID)
	if err != nil {
		return eligibility{}, err
	}
	if !target.Enrollment.Valid {
		return eligibility{}, fmt.Errorf("%w: %w: declaration validation enrollment axis is unavailable", errEligibilityUnavailable, errDeclarationValidation)
	}
	validationTarget, err := validationtarget.Read(ctx, queries, uuid.UUID(enrolmentID.Bytes))
	if err != nil {
		return eligibility{}, err
	}
	basis := eligibility{capabilities: ParseClientCapabilities(rawCapabilities), target: validationTarget}
	basis.serverCapabilities, err = readServerCapabilities(ctx, queries, enrolmentID, basis.capabilities, basis.target)
	if errors.Is(err, errEligibilityUnavailable) {
		basis.serverCapabilitiesUnjudged = err
		basis.serverCapabilities, err = listedServerCapabilities(ctx, queries, enrolmentID)
	}
	return basis, err
}

// readServedEligibility is readEligibility for a manifest read. A read is not the
// place to act on capabilities nobody has reported yet: straight after a
// re-enrolment it would withdraw everything the device has. The sweep keeps the
// manifest the same way (sweepManifest). A write (recomputeManifest) admits
// no new revisions without a current report.
func readServedEligibility(ctx context.Context, queries *mdmdb.Queries, enrolmentID pgtype.UUID) (eligibility, error) {
	basis, err := readEligibility(ctx, queries, enrolmentID)
	if err == nil && !basis.capabilities.Known {
		return eligibility{}, fmt.Errorf("%w: no current client capabilities", errEligibilityUnavailable)
	}
	if err == nil && basis.serverCapabilitiesUnjudged != nil {
		return eligibility{}, basis.serverCapabilitiesUnjudged
	}
	return basis, err
}

// judge is the one evaluation behind the stored manifest and the served reads.
func (basis eligibility) judge(rows []mdmdb.GetMDMDeclarativeManifestRow) ([]mdmdb.GetMDMDeclarativeManifestRow, error) {
	permits := basis.capabilities.Permits
	if basis.anyCapability {
		permits = func(string, string) bool { return true }
	}
	eligible, err := manifestRows(rows, permits, basis.target)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errEligibilityUnavailable, err)
	}
	return eligible, nil
}

// eligibleRows judges every assigned current revision.
func eligibleRows(ctx context.Context, queries *mdmdb.Queries, enrolmentID pgtype.UUID, basis eligibility) ([]mdmdb.GetMDMDeclarativeManifestRow, error) {
	rows, err := queries.GetMDMDeclarativeManifest(ctx, enrolmentID)
	if err != nil {
		return nil, err
	}
	rows = withoutReservedRows(rows)
	for _, row := range rows {
		if activation, ok := latestUpdateActivation(row); ok {
			rows = append(rows, activation)
		}
	}
	if basis.listed != nil {
		rows = slices.DeleteFunc(rows, func(row mdmdb.GetMDMDeclarativeManifestRow) bool { return !basis.listed.lists(row) })
	}
	var pairs []mdmdb.GetMDMDeclarativeManifestRow
	for _, row := range rows {
		if !betaConfiguration(row) {
			continue
		}
		activation, err := basis.betaActivation(ctx, queries, enrolmentID, row)
		if errors.Is(err, ErrDeclarationNotFound) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if basis.listed == nil || basis.listed.lists(activation) {
			pairs = append(pairs, row, activation)
		}
	}
	eligible, err := basis.judgeAssigned(ctx, queries, enrolmentID, slices.DeleteFunc(rows, betaConfiguration))
	if err != nil {
		return nil, err
	}
	return basis.withServerCapabilities(append(eligible, pairs...)), nil
}

func manifestFromRows(rows []mdmdb.GetMDMDeclarativeManifestRow) (Manifest, error) {
	snapshot := Snapshot{}
	for _, row := range rows {
		item := Item{Identifier: row.Identifier, ServerToken: row.ServerToken}
		switch row.DeclarationClass {
		case "activation":
			snapshot.Activations = append(snapshot.Activations, item)
		case "asset":
			snapshot.Assets = append(snapshot.Assets, item)
		case "configuration":
			snapshot.Configurations = append(snapshot.Configurations, item)
		case "management":
			snapshot.Management = append(snapshot.Management, item)
		default:
			return Manifest{}, fmt.Errorf("stored declaration has invalid class %q", row.DeclarationClass)
		}
	}
	return BuildManifest(snapshot), nil
}

func appendUUIDOnce(values []pgtype.UUID, candidate pgtype.UUID) []pgtype.UUID {
	for _, value := range values {
		if value == candidate {
			return values
		}
	}
	return append(values, candidate)
}

// lockEnrolmentManifests serializes every declaration write that can update a
// shared enrolment snapshot. The byte-order sort makes multi-enrolment saves
// acquire locks in one global order, preventing deadlocks.
func lockEnrolmentManifests(ctx context.Context, queries *mdmdb.Queries, enrolmentIDs []pgtype.UUID) error {
	ordered := append([]pgtype.UUID(nil), enrolmentIDs...)
	sort.Slice(ordered, func(left, right int) bool {
		return bytes.Compare(ordered[left].Bytes[:], ordered[right].Bytes[:]) < 0
	})
	for _, enrolmentID := range ordered {
		if err := queries.LockMDMEnrolmentDeclarationManifest(ctx, enrolmentID); err != nil {
			return err
		}
	}
	return nil
}

func validDeclarationClass(value string) bool {
	switch value {
	case "activation", "asset", "configuration", "management":
		return true
	default:
		return false
	}
}

func declarationTypeMatchesClass(declarationClass, declarationType string) bool {
	prefix := "com.apple." + declarationClass + "."
	return validDeclarationClass(declarationClass) && len(declarationType) > len(prefix) && strings.HasPrefix(declarationType, prefix)
}

package httpapi

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/codeownership"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/appinstall"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue/titles"
)

// MDMPackageCatalogueService is the one catalogue service the console and API
// share (#1132).
type MDMPackageCatalogueService interface {
	SearchCatalogue(context.Context, auth.Session, string) (pkgcatalogue.Catalogue, error)
	CreateItem(context.Context, auth.Session, pkgcatalogue.ItemInput) (pkgcatalogue.Item, bool, error)
	InspectPackage(context.Context, auth.Session, io.Reader, int64, *[sha256.Size]byte) (pkgcatalogue.PackageInspection, error)
	CreateItemFromPackage(context.Context, auth.Session, pkgcatalogue.PackageIntake, io.Reader) (pkgcatalogue.Item, bool, error)
	ReadDefinitions(context.Context, auth.Session) (pkgcatalogue.Definitions, error)
	AdmitDefinitions(context.Context, auth.Session, io.Reader, int64, *[sha256.Size]byte) (pkgcatalogue.DefinitionsPackage, bool, error)
	ApproveDefinitions(context.Context, auth.Session, uuid.UUID, uuid.UUID, [sha256.Size]byte) (pkgcatalogue.DefinitionsPackage, error)
	SetPresentation(context.Context, auth.Session, uuid.UUID, string, string, string) (pkgcatalogue.Presentation, error)
	RenameItem(context.Context, auth.Session, uuid.UUID, string) (pkgcatalogue.Item, error)
	SetDeliveryRoute(context.Context, auth.Session, uuid.UUID, string) (pkgcatalogue.Item, error)
	SetPatcherLabel(context.Context, auth.Session, uuid.UUID, *string) (pkgcatalogue.Item, error)
	SetItemScripts(context.Context, auth.Session, uuid.UUID, pkgcatalogue.ItemScriptChoices) (pkgcatalogue.ItemScripts, error)
	RetireItem(context.Context, auth.Session, uuid.UUID) (pkgcatalogue.Item, error)
	RetireRevision(context.Context, auth.Session, uuid.UUID, uuid.UUID, [sha256.Size]byte) (pkgcatalogue.Revision, error)
	ReadItem(context.Context, auth.Session, uuid.UUID, *int64) (pkgcatalogue.ItemDetail, error)
	CheckCuratedRelease(context.Context, auth.Session, uuid.UUID) (pkgcatalogue.ReleaseCheck, error)
	ReadCuratedPolicy(context.Context, auth.Session, uuid.UUID) (pkgcatalogue.CuratedPolicy, error)
	SetCuratedPolicy(context.Context, auth.Session, uuid.UUID, string, string, uuid.UUID) (pkgcatalogue.CuratedPolicy, error)
	ReadReleaseSource(context.Context, auth.Session, uuid.UUID) (pkgcatalogue.ReleaseSourceStatus, error)
	SetReleaseSource(context.Context, auth.Session, uuid.UUID, string, *[sha256.Size]byte) error
	ImportSavedRelease(context.Context, auth.Session, uuid.UUID) (pkgcatalogue.Revision, bool, error)
	AdmitRevision(context.Context, auth.Session, uuid.UUID, io.Reader, int64, *[sha256.Size]byte) (pkgcatalogue.Revision, bool, error)
	ImportRevision(context.Context, auth.Session, uuid.UUID, string, *[sha256.Size]byte) (pkgcatalogue.Revision, bool, error)
	ImportCuratedRevision(context.Context, auth.Session, uuid.UUID, string) (pkgcatalogue.Revision, bool, error)
	ApproveRevision(context.Context, auth.Session, uuid.UUID, uuid.UUID, [sha256.Size]byte) (pkgcatalogue.Revision, error)
	PromoteRevision(context.Context, auth.Session, uuid.UUID, uuid.UUID, [sha256.Size]byte) (pkgcatalogue.Item, error)
	InstallOnMac(context.Context, auth.Session, uuid.UUID, uuid.UUID, uuid.UUID, string) (appinstall.Delivery, error)
	UninstallFromMac(context.Context, auth.Session, uuid.UUID, uuid.UUID) (pkgcatalogue.MacRequest, error)
	OpenRevision(context.Context, auth.Session, uuid.UUID, uuid.UUID) (pkgcatalogue.Download, error)
	ReadAssignments(context.Context, auth.Session, uuid.UUID) (pkgcatalogue.Assignments, error)
	SetAssignment(context.Context, auth.Session, uuid.UUID, pkgcatalogue.AssignmentInput) (pkgcatalogue.Assignment, bool, error)
	WithdrawAssignment(context.Context, auth.Session, uuid.UUID, uuid.UUID) (pkgcatalogue.Assignment, error)
	ReadAssignmentStatus(context.Context, auth.Session, uuid.UUID, string) (pkgcatalogue.AssignmentStatus, error)
	Reconcile(context.Context, auth.Session, uuid.UUID, string) (pkgcatalogue.ReconcileResult, error)
	RetryDeliveries(context.Context, auth.Session, uuid.UUID, uuid.UUID, []uuid.UUID) (int, error)
	RetryScriptStep(context.Context, auth.Session, uuid.UUID, uuid.UUID) (bool, error)
	ReadScriptOutput(context.Context, auth.Session, uuid.UUID, uuid.UUID) (pkgcatalogue.ScriptOutput, error)
	ReadMacRequests(context.Context, auth.Session, uuid.UUID) (pkgcatalogue.MacRequests, error)
	MDMSelfServiceService
	AgentManagedItemsService
}

// MDMPackageCatalogueRoutesConfig mounts the browser catalogue routes. Devices
// fetch hosted manifests and packages through other, signed routes.
type MDMPackageCatalogueRoutesConfig struct {
	Sessions       OwnerEnrollmentSessions
	Service        MDMPackageCatalogueService
	ExpectedOrigin string
}

const (
	mdmPackageCataloguePath               = "/api/v1/mdm/package-catalogue"
	mdmPackageCatalogueItemsPath          = mdmPackageCataloguePath + "/items"
	mdmPackageCatalogueItemPath           = mdmPackageCatalogueItemsPath + "/{itemId}"
	mdmPackageCatalogueRevisionPath       = mdmPackageCatalogueItemPath + "/revisions"
	mdmPackageCatalogueApprovalPath       = mdmPackageCatalogueRevisionPath + "/{revisionId}/approval"
	mdmPackageCatalogueRetireItemPath     = mdmPackageCatalogueItemPath + "/retirement"
	mdmPackageCatalogueRetireRevisionPath = mdmPackageCatalogueRevisionPath + "/{revisionId}/retirement"
	mdmPackageCataloguePackagePath        = mdmPackageCatalogueRevisionPath + "/{revisionId}/package"
	mdmPackageCataloguePromotePath        = mdmPackageCatalogueItemPath + "/promotion"
	mdmPackageCatalogueInstallPath        = mdmPackageCatalogueItemPath + "/install"
	mdmPackageCatalogueUninstallPath      = mdmPackageCatalogueItemPath + "/uninstall"
	mdmPackageCataloguePresentationPath   = mdmPackageCatalogueItemPath + "/presentation"
	mdmPackageCatalogueRenamePath         = mdmPackageCatalogueItemPath + "/rename"
	mdmPackageCatalogueDeliveryRoutePath  = mdmPackageCatalogueItemPath + "/delivery-route"
	mdmPackageCataloguePatcherLabelPath   = mdmPackageCatalogueItemPath + "/patcher-label"
	mdmPackageCatalogueScriptsPath        = mdmPackageCatalogueItemPath + "/scripts"
	mdmPackageCatalogueInspectionPath     = mdmPackageCatalogueItemsPath + "/inspection"
	mdmPackageCatalogueIntakePath         = mdmPackageCatalogueItemsPath + "/from-package"

	mdmPackageCatalogueDefinitionsPath        = mdmPackageCataloguePath + "/definitions"
	mdmPackageCatalogueDefinitionApprovalPath = mdmPackageCatalogueDefinitionsPath + "/{itemId}/revisions/{revisionId}/approval"

	mdmPackageCatalogueCuratedPolicyPath = mdmPackageCatalogueItemPath + "/curated-policy"
	mdmPackageCatalogueReleaseSourcePath = mdmPackageCatalogueItemPath + "/release-source"
	mdmPackageCatalogueReleaseCheckPath  = mdmPackageCatalogueItemPath + "/release-check"
	mdmPackageCatalogueAssignmentsPath   = mdmPackageCatalogueItemPath + "/assignments"
	mdmPackageCatalogueWithdrawalPath    = mdmPackageCatalogueAssignmentsPath + "/{assignmentId}/withdrawal"
	mdmPackageCatalogueStatusPath        = mdmPackageCatalogueItemPath + "/assignment-status"
	mdmPackageCatalogueReconcilePath     = mdmPackageCatalogueItemPath + "/reconciliation"
	mdmPackageCatalogueRetryPath         = mdmPackageCatalogueItemPath + "/delivery-retries"
	mdmPackageCatalogueStepRetryPath     = mdmPackageCatalogueItemPath + "/script-steps/{stepId}/retry"
	mdmPackageCatalogueStepOutputPath    = mdmPackageCatalogueItemPath + "/script-steps/{stepId}/output"
	mdmPackageCatalogueMacRequestsPath   = mdmPackageCatalogueItemPath + "/mac-requests"
)

// MountMDMPackageCatalogueRoutes registers the catalogue routes. Every route
// needs a browser session or an admitted agent grant; the service checks
// fleet.read for reads, software.manage to add, admit, approve or promote a
// package and operations.create for every other mutation. Curated advancement
// needs fresh authority and changing its policy needs the Owner. Serve the router behind ComposeBodyReadDeadline
// to bound request bodies, including refused uploads.
func MountMDMPackageCatalogueRoutes(router chi.Router, config MDMPackageCatalogueRoutesConfig) error {
	if router == nil || config.Sessions == nil || config.Service == nil || !validHTTPSOrigin(config.ExpectedOrigin) {
		return errors.New("package catalogue routes require browser sessions, the catalogue service and a canonical HTTPS origin")
	}
	routes := mdmPackageCatalogueRoutes{config: config, browser: ownerEnrollmentRoutes{sessions: config.Sessions, expectedOrigin: config.ExpectedOrigin}}
	router.Method(http.MethodGet, mdmPackageCataloguePath, agentOperation{authz.FleetRead, routes.catalogue})
	router.Method(http.MethodPost, mdmPackageCatalogueItemsPath, agentOperation{authz.SoftwareManage, routes.createItem})
	router.Method(http.MethodPost, mdmPackageCatalogueInspectionPath, agentOperation{authz.SoftwareManage, routes.inspectPackage})
	router.Method(http.MethodPost, mdmPackageCatalogueIntakePath, agentOperation{authz.SoftwareManage, routes.createFromPackage})
	router.Method(http.MethodGet, mdmPackageCatalogueDefinitionsPath, agentOperation{authz.FleetRead, routes.definitions})
	router.Method(http.MethodPost, mdmPackageCatalogueDefinitionsPath, agentOperation{authz.SoftwareManage, routes.admitDefinitions})
	router.Method(http.MethodPost, mdmPackageCatalogueDefinitionApprovalPath, agentOperation{authz.SoftwareManage, routes.approveDefinitions})
	router.Method(http.MethodGet, mdmPackageCatalogueItemPath, agentOperation{authz.FleetRead, routes.item})
	router.Method(http.MethodPost, mdmPackageCataloguePresentationPath, agentOperation{authz.OperationsCreate, routes.setPresentation})
	router.Method(http.MethodPost, mdmPackageCatalogueRenamePath, agentOperation{authz.OperationsCreate, routes.renameItem})
	router.Method(http.MethodPost, mdmPackageCatalogueDeliveryRoutePath, agentOperation{authz.OperationsCreate, routes.setDeliveryRoute})
	router.Method(http.MethodPost, mdmPackageCataloguePatcherLabelPath, agentOperation{authz.OperationsCreate, routes.setPatcherLabel})
	router.Method(http.MethodPost, mdmPackageCatalogueScriptsPath, agentOperation{authz.SoftwareManage, routes.setScripts})
	router.Method(http.MethodPost, mdmPackageCatalogueReleaseCheckPath, agentOperation{authz.OperationsCreate, routes.checkRelease})
	router.Method(http.MethodGet, mdmPackageCatalogueCuratedPolicyPath, agentOperation{authz.FleetRead, routes.readCuratedPolicy})
	router.Method(http.MethodPost, mdmPackageCatalogueCuratedPolicyPath, agentOperation{authz.OperationsCreate, routes.setCuratedPolicy})
	router.Method(http.MethodGet, mdmPackageCatalogueReleaseSourcePath, agentOperation{authz.FleetRead, routes.readReleaseSource})
	router.Method(http.MethodPost, mdmPackageCatalogueReleaseSourcePath, agentOperation{authz.SoftwareManage, routes.setReleaseSource})
	router.Method(http.MethodPost, mdmPackageCatalogueRevisionPath, agentOperation{authz.SoftwareManage, routes.upload})
	router.Method(http.MethodPost, mdmPackageCatalogueApprovalPath, agentOperation{authz.SoftwareManage, routes.approve})
	router.Method(http.MethodPost, mdmPackageCatalogueRetireItemPath, agentOperation{authz.OperationsCreate, routes.retireItem})
	router.Method(http.MethodPost, mdmPackageCatalogueRetireRevisionPath, agentOperation{authz.OperationsCreate, routes.retireRevision})
	router.Method(http.MethodPost, mdmPackageCataloguePromotePath, agentOperation{authz.SoftwareManage, routes.promote})
	router.Method(http.MethodPost, mdmPackageCatalogueInstallPath, agentOperation{authz.OperationsCreate, routes.install})
	router.Method(http.MethodPost, mdmPackageCatalogueUninstallPath, agentOperation{authz.SoftwareManage, routes.uninstall})
	router.Method(http.MethodGet, mdmPackageCataloguePackagePath, agentOperation{authz.FleetRead, routes.download})
	router.Method(http.MethodGet, mdmPackageCatalogueAssignmentsPath, agentOperation{authz.FleetRead, routes.assignments})
	router.Method(http.MethodPost, mdmPackageCatalogueAssignmentsPath, agentOperation{authz.OperationsCreate, routes.assign})
	router.Method(http.MethodPost, mdmPackageCatalogueWithdrawalPath, agentOperation{authz.OperationsCreate, routes.withdraw})
	router.Method(http.MethodGet, mdmPackageCatalogueStatusPath, agentOperation{authz.FleetRead, routes.assignmentStatus})
	router.Method(http.MethodPost, mdmPackageCatalogueReconcilePath, agentOperation{authz.OperationsCreate, routes.reconcile})
	router.Method(http.MethodPost, mdmPackageCatalogueRetryPath, agentOperation{authz.OperationsCreate, routes.retryDeliveries})
	router.Method(http.MethodPost, mdmPackageCatalogueStepRetryPath, agentOperation{authz.OperationsCreate, routes.retryScriptStep})
	router.Method(http.MethodGet, mdmPackageCatalogueStepOutputPath, agentOperation{authz.FleetRead, routes.scriptOutput})
	router.Method(http.MethodGet, mdmPackageCatalogueMacRequestsPath, agentOperation{authz.FleetRead, routes.macRequests})
	routes.mountSelfService(router, config.Service)
	return nil
}

type mdmPackageCatalogueRoutes struct {
	config  MDMPackageCatalogueRoutesConfig
	browser ownerEnrollmentRoutes
}

var (
	mdmPackageCatalogueItemSchema = strictObject{fields: map[string]strictRule{
		"displayName": {kind: strictString}, "installerIdentifier": {kind: strictString}, "publisherTeamId": {kind: strictString},
		"targetBundleIdentifier": {kind: strictString}, "targetVersionField": {kind: strictString},
	}, required: required("displayName", "installerIdentifier", "publisherTeamId", "targetBundleIdentifier", "targetVersionField")}
	mdmPackageCatalogueApprovalSchema  = strictObject{fields: map[string]strictRule{"packageSha256": {kind: strictString}}, required: required("packageSha256")}
	mdmPackageCataloguePromoteSchema   = strictObject{fields: map[string]strictRule{"revisionId": {kind: strictString}, "packageSha256": {kind: strictString}}, required: required("revisionId", "packageSha256")}
	mdmPackageCatalogueInstallSchema   = strictObject{fields: map[string]strictRule{"enrolmentId": {kind: strictString}, "revisionId": {kind: strictString}}, required: required("enrolmentId")}
	mdmPackageCatalogueUninstallSchema = strictObject{fields: map[string]strictRule{"enrolmentId": {kind: strictString}}, required: required("enrolmentId")}
	mdmPackageCatalogueAssignSchema    = strictObject{fields: map[string]strictRule{
		"targetKind": {kind: strictString}, "targetId": {kind: strictString}, "versionPolicy": {kind: strictString}, "revisionId": {kind: strictString},
		"prerequisiteItemId": {kind: strictString}, "minimumOsVersion": {kind: strictString},
		"mode": {kind: strictString}, "releaseDelayDays": {kind: strictNumber}, "deadlineDays": {kind: strictNumber},
	}, required: required("targetKind", "targetId", "versionPolicy")}
	mdmPackageCatalogueEmptySchema     = strictObject{fields: map[string]strictRule{}, required: required()}
	mdmPackageCatalogueReconcileSchema = strictObject{fields: map[string]strictRule{"after": {kind: strictString}}, required: required()}
	mdmPackageCatalogueRetrySchema     = strictObject{fields: map[string]strictRule{
		"assignmentId": {kind: strictString}, "deliveryIds": {kind: strictStringArray},
	}, required: required("deliveryIds")}
	mdmPackageCatalogueImportSchema = strictObject{fields: map[string]strictRule{
		"sourceUrl": {kind: strictString}, "packageSha256": {kind: strictString}, "curatedTitleId": {kind: strictString}, "savedSource": {kind: strictBoolean},
	}, required: required()}
	mdmPackageCatalogueReleaseSourceSchema = strictObject{fields: map[string]strictRule{
		"sourceUrl": {kind: strictString}, "packageSha256": {kind: strictString},
	}, required: required("sourceUrl")}
)

func catalogueUUID(request *http.Request, name string) (uuid.UUID, bool) {
	raw := chi.URLParam(request, name)
	id, err := canonicalid.Read(raw)
	return id, err == nil
}

func catalogueDigest(text string) ([sha256.Size]byte, bool) {
	var out [sha256.Size]byte
	if len(text) != 64 || strings.ToLower(text) != text {
		return out, false
	}
	raw, err := hex.DecodeString(text)
	if err != nil {
		return out, false
	}
	copy(out[:], raw)
	return out, true
}

// validRead is a browser GET with no body, Content-Type or Idempotency-Key.
// allowed names the only query parameter the route accepts, if any.
func (routes mdmPackageCatalogueRoutes) validRead(request *http.Request, allowed ...string) bool {
	if request == nil || request.Method != http.MethodGet || request.URL == nil || request.URL.ForceQuery || !emptyBody(request) ||
		!ownerTransportHeader(request, "Sec-Fetch-Site", "same-origin") || !ownerTransportHeader(request, "Sec-Fetch-Mode", "cors") ||
		headerPresent(request, "Content-Type") || headerPresent(request, "Content-Encoding") || headerPresent(request, "Idempotency-Key") || headerPresent(request, "Range") {
		return false
	}
	if request.URL.RawQuery != "" {
		// Each parameter must be one of allowed, once.
		query := request.URL.Query()
		if len(query) == 0 {
			return false
		}
		for name, values := range query {
			if name == "" || !slices.Contains(allowed, name) || len(values) != 1 {
				return false
			}
		}
	}
	origins := request.Header.Values("Origin")
	return len(origins) <= 1 && (len(origins) == 0 || origins[0] == routes.config.ExpectedOrigin)
}

func (routes mdmPackageCatalogueRoutes) validMutation(request *http.Request, contentType string) bool {
	return routes.validMutationTransport(request, contentType) && !headerPresent(request, "Idempotency-Key")
}

func (routes mdmPackageCatalogueRoutes) validMutationTransport(request *http.Request, contentType string) bool {
	return request != nil && request.URL.RawQuery == "" && !request.URL.ForceQuery && exactSingletonHeader(request, "Content-Type", contentType) &&
		ownerTransportHeader(request, "Origin", routes.config.ExpectedOrigin) && ownerTransportHeader(request, "Sec-Fetch-Site", "same-origin") &&
		ownerTransportHeader(request, "Sec-Fetch-Mode", "cors") && !headerPresent(request, "Content-Encoding") && !headerPresent(request, "Range")
}

func (routes mdmPackageCatalogueRoutes) failure(writer http.ResponseWriter, err error) {
	if codeownership.WriteConflict(writer, err) {
		return
	}
	var refused pkgcatalogue.RefusedError
	switch {
	case errors.As(err, &refused):
		writeNoStoreJSON(writer, http.StatusUnprocessableEntity, map[string]any{"error": "package-refused", "reason": refused.Reason})
	case errors.Is(err, pkgcatalogue.ErrInvalid), errors.Is(err, appinstall.ErrInvalidDelivery):
		writeFailure(writer, FailureSet{Schema: err})
	case errors.Is(err, pkgcatalogue.ErrForbidden), errors.Is(err, appinstall.ErrForbidden):
		writeFailure(writer, FailureSet{Authorization: err})
	case errors.Is(err, pkgcatalogue.ErrNotFound), errors.Is(err, appinstall.ErrNotFound):
		writeFailure(writer, FailureSet{Resource: err})
	case errors.Is(err, pkgcatalogue.ErrAssignmentLimit):
		// A closed code the console names: the item is at liveAssignmentsPerItem.
		writeNoStoreJSON(writer, http.StatusConflict, map[string]any{"error": "assignment-limit"})
	case errors.Is(err, pkgcatalogue.ErrPrerequisiteCycle):
		writeNoStoreJSON(writer, http.StatusConflict, map[string]any{"error": "prerequisite-cycle"})
	case errors.Is(err, pkgcatalogue.ErrVendorSelfUpdate):
		writeNoStoreJSON(writer, http.StatusConflict, map[string]any{"error": pkgcatalogue.IneligibleUpdateOwner, "reason": pkgcatalogue.VendorSelfUpdateReason})
	case errors.Is(err, pkgcatalogue.ErrUpdateOwner):
		writeNoStoreJSON(writer, http.StatusConflict, map[string]any{"error": pkgcatalogue.IneligibleUpdateOwner})
	case errors.Is(err, pkgcatalogue.ErrDeliveryRoute):
		// A closed code the console names: another delivery route owns the item (#1710).
		writeNoStoreJSON(writer, http.StatusConflict, map[string]any{"error": "delivery-route"})
	case errors.Is(err, pkgcatalogue.ErrDeliveryRouteHeld):
		// A closed code the console names: withdraw the live assignments and offers first.
		writeNoStoreJSON(writer, http.StatusConflict, map[string]any{"error": "delivery-route-held"})
	case errors.Is(err, pkgcatalogue.ErrScriptsAttached):
		writeNoStoreJSON(writer, http.StatusConflict, map[string]any{"error": "scripts-attached"})
	case errors.Is(err, pkgcatalogue.ErrUninstallMissing):
		writeNoStoreJSON(writer, http.StatusConflict, map[string]any{"error": "uninstall-script-missing"})
	case errors.Is(err, pkgcatalogue.ErrAssigned):
		writeNoStoreJSON(writer, http.StatusConflict, map[string]any{"error": "assigned"})
	case errors.Is(err, pkgcatalogue.ErrScriptApproval):
		writeNoStoreJSON(writer, http.StatusConflict, map[string]any{"error": pkgcatalogue.StateScriptApproval})
	case errors.Is(err, pkgcatalogue.ErrScriptAgent):
		writeNoStoreJSON(writer, http.StatusConflict, map[string]any{"error": pkgcatalogue.StateScriptAgent})
	case errors.Is(err, pkgcatalogue.ErrScriptChanged):
		writeNoStoreJSON(writer, http.StatusConflict, map[string]any{"error": "script-changed"})
	case errors.Is(err, pkgcatalogue.ErrScriptUnavailable):
		writeNoStoreJSON(writer, http.StatusConflict, map[string]any{"error": "script-unavailable"})
	case errors.Is(err, pkgcatalogue.ErrOSBelowMinimum):
		// Closed codes the console names: the package's own macOS minimum.
		writeNoStoreJSON(writer, http.StatusConflict, map[string]any{"error": pkgcatalogue.PrerequisiteOSBelowMinimum})
	case errors.Is(err, pkgcatalogue.ErrOSInventoryUnavailable):
		writeNoStoreJSON(writer, http.StatusConflict, map[string]any{"error": pkgcatalogue.PrerequisiteOSInventoryUnavailable})
	case errors.Is(err, pkgcatalogue.ErrConflict), errors.Is(err, appinstall.ErrIdempotencyConflict):
		writeFailure(writer, FailureSet{State: err})
	case errors.Is(err, pkgcatalogue.ErrDeliveryUnavailable):
		writeFailure(writer, FailureSet{Dependency: err})
	case errors.Is(err, pkgcatalogue.ErrImportBusy):
		// A closed code the console names: the server is already fetching
		// as many vendor URLs as it allows at once.
		writeNoStoreJSON(writer, http.StatusTooManyRequests, map[string]any{"error": "import-busy"})
	case errors.Is(err, pkgcatalogue.ErrSourceUnavailable):
		// A closed code the console names: the vendor URL gave no package.
		writeNoStoreJSON(writer, http.StatusUnprocessableEntity, map[string]any{"error": "source-unavailable"})
	default:
		writeFailure(writer, FailureSet{Dependency: err})
	}
}

// The read DTO projects reviewed facts without exposing internal archive
// locators or member names, even when a definition contains those fields.
type mdmPackageCatalogueRead struct {
	Admission     pkgcatalogue.Admission            `json:"admission"`
	Items         []pkgcatalogue.Item               `json:"items"`
	Truncated     bool                              `json:"truncated"`
	CuratedTitles []mdmPackageCatalogueCuratedTitle `json:"curatedTitles"`
}

type mdmPackageCatalogueCuratedTitle struct {
	ID                     string                `json:"id"`
	DisplayName            string                `json:"displayName"`
	InstallerIdentifier    string                `json:"installerIdentifier"`
	PublisherTeamID        string                `json:"publisherTeamId"`
	TargetBundleIdentifier string                `json:"targetBundleIdentifier"`
	TargetVersionField     string                `json:"targetVersionField"`
	Platform               string                `json:"platform"`
	EligibilitySource      string                `json:"eligibilitySource"`
	ReleaseSource          *titles.ReleaseSource `json:"releaseSource"`
	NonFeed                *titles.NonFeed       `json:"nonFeed,omitempty"`
}

func (routes mdmPackageCatalogueRoutes) catalogue(writer http.ResponseWriter, request *http.Request) {
	if !routes.validRead(request, "search") {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	query, err := url.ParseQuery(request.URL.RawQuery)
	if err != nil {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := routes.browser.authorizeRequest(writer, request)
	if !ok {
		return
	}
	result, err := routes.config.Service.SearchCatalogue(request.Context(), session, query.Get("search"))
	if err != nil {
		routes.failure(writer, err)
		return
	}
	listed := make([]mdmPackageCatalogueCuratedTitle, len(result.CuratedTitles))
	for i, title := range result.CuratedTitles {
		listed[i] = mdmPackageCatalogueCuratedTitle{
			ID: title.ID, DisplayName: title.DisplayName, InstallerIdentifier: title.InstallerIdentifier, PublisherTeamID: title.PublisherTeamID,
			TargetBundleIdentifier: title.TargetBundleIdentifier, TargetVersionField: title.TargetVersionField,
			Platform: title.Platform, EligibilitySource: title.EligibilitySource, ReleaseSource: title.ReleaseSource, NonFeed: title.NonFeed,
		}
	}
	writeNoStoreJSON(writer, http.StatusOK, mdmPackageCatalogueRead{
		Admission: result.Admission, Items: result.Items, Truncated: result.Truncated, CuratedTitles: listed,
	})
}

func (routes mdmPackageCatalogueRoutes) createItem(writer http.ResponseWriter, request *http.Request) {
	if !routes.validMutation(request, "application/json") {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	fields, ok := routes.browser.strictBody(writer, request, mdmPackageCatalogueItemSchema)
	if !ok {
		return
	}
	var input pkgcatalogue.ItemInput
	values := []*string{&input.DisplayName, &input.InstallerIdentifier, &input.PublisherTeamID, &input.TargetBundleIdentifier, &input.TargetVersionField}
	for index, name := range []string{"displayName", "installerIdentifier", "publisherTeamId", "targetBundleIdentifier", "targetVersionField"} {
		value, valid := decodeJSONString(fields[name])
		if !valid {
			writeFailure(writer, FailureSet{Schema: errInvalidRequest, Parameter: name})
			return
		}
		*values[index] = value
	}
	session, ok := routes.browser.authorizeRequest(writer, request)
	if !ok {
		return
	}
	item, created, err := routes.config.Service.CreateItem(request.Context(), session, input)
	if err != nil {
		routes.failure(writer, err)
		return
	}
	status := http.StatusOK
	if created {
		status = http.StatusCreated
	}
	writeNoStoreJSON(writer, status, item)
}

var mdmCatalogueRenameSchema = strictObject{fields: map[string]strictRule{
	"displayName": {kind: strictString},
}, required: required("displayName")}

func (routes mdmPackageCatalogueRoutes) renameItem(writer http.ResponseWriter, request *http.Request) {
	item, valid := catalogueUUID(request, "itemId")
	if !valid || !routes.validMutation(request, "application/json") {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := routes.browser.authorizeRequest(writer, request)
	if !ok {
		return
	}
	fields, ok := routes.browser.strictBody(writer, request, mdmCatalogueRenameSchema)
	if !ok {
		return
	}
	name, valid := decodeJSONString(fields["displayName"])
	if !valid {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest, Parameter: "displayName"})
		return
	}
	value, err := routes.config.Service.RenameItem(request.Context(), session, item, name)
	if err != nil {
		routes.failure(writer, err)
		return
	}
	writeNoStoreJSON(writer, http.StatusOK, value)
}

var mdmCatalogueDeliveryRouteSchema = strictObject{fields: map[string]strictRule{
	"deliveryRoute": {kind: strictString},
}, required: required("deliveryRoute")}

func (routes mdmPackageCatalogueRoutes) setDeliveryRoute(writer http.ResponseWriter, request *http.Request) {
	item, valid := catalogueUUID(request, "itemId")
	if !valid || !routes.validMutation(request, "application/json") {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := routes.browser.authorizeRequest(writer, request)
	if !ok {
		return
	}
	fields, ok := routes.browser.strictBody(writer, request, mdmCatalogueDeliveryRouteSchema)
	if !ok {
		return
	}
	route, valid := decodeJSONString(fields["deliveryRoute"])
	if !valid || !pkgcatalogue.ValidDeliveryRoute(route) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest, Parameter: "deliveryRoute"})
		return
	}
	value, err := routes.config.Service.SetDeliveryRoute(request.Context(), session, item, route)
	if err != nil {
		routes.failure(writer, err)
		return
	}
	writeNoStoreJSON(writer, http.StatusOK, value)
}

var mdmCataloguePatcherLabelSchema = strictObject{fields: map[string]strictRule{
	"patcherLabel": {kind: strictNullableString},
}, required: required("patcherLabel")}

func (routes mdmPackageCatalogueRoutes) setPatcherLabel(writer http.ResponseWriter, request *http.Request) {
	item, valid := catalogueUUID(request, "itemId")
	if !valid || !routes.validMutation(request, "application/json") {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := routes.browser.authorizeRequest(writer, request)
	if !ok {
		return
	}
	fields, ok := routes.browser.strictBody(writer, request, mdmCataloguePatcherLabelSchema)
	if !ok {
		return
	}
	var label *string
	if err := json.Unmarshal(fields["patcherLabel"], &label); err != nil {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest, Parameter: "patcherLabel"})
		return
	}
	value, err := routes.config.Service.SetPatcherLabel(request.Context(), session, item, label)
	if err != nil {
		routes.failure(writer, err)
		return
	}
	writeNoStoreJSON(writer, http.StatusOK, value)
}

var mdmCatalogueScriptSchema = strictObject{fields: map[string]strictRule{
	"scriptId": {kind: strictString}, "revision": {kind: strictNumber},
}, required: required("scriptId", "revision")}

var mdmCatalogueScriptsSchema = strictObject{fields: map[string]strictRule{
	"preInstall": {kind: strictNullableObjectKind, object: mdmCatalogueScriptSchema}, "postInstall": {kind: strictNullableObjectKind, object: mdmCatalogueScriptSchema},
	"uninstall": {kind: strictNullableObjectKind, object: mdmCatalogueScriptSchema},
}, required: required("preInstall", "postInstall", "uninstall")}

// catalogueScriptChoice reads one approved script revision; null is no script.
func catalogueScriptChoice(raw json.RawMessage) (*pkgcatalogue.ScriptChoice, bool) {
	var body *struct {
		ScriptID string `json:"scriptId"`
		Revision int64  `json:"revision"`
	}
	if err := json.Unmarshal(raw, &body); err != nil {
		return nil, false
	}
	if body == nil {
		return nil, true
	}
	script, err := canonicalid.Read(body.ScriptID)
	if err != nil || body.Revision < 1 {
		return nil, false
	}
	return &pkgcatalogue.ScriptChoice{ScriptID: script, Revision: body.Revision}, true
}

func (routes mdmPackageCatalogueRoutes) setScripts(writer http.ResponseWriter, request *http.Request) {
	item, valid := catalogueUUID(request, "itemId")
	if !valid || !routes.validMutation(request, "application/json") {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := routes.browser.authorizeRequest(writer, request)
	if !ok {
		return
	}
	fields, ok := routes.browser.strictBody(writer, request, mdmCatalogueScriptsSchema)
	if !ok {
		return
	}
	var choices pkgcatalogue.ItemScriptChoices
	for _, field := range []struct {
		name   string
		choice **pkgcatalogue.ScriptChoice
	}{{"preInstall", &choices.PreInstall}, {"postInstall", &choices.PostInstall}, {"uninstall", &choices.Uninstall}} {
		if *field.choice, valid = catalogueScriptChoice(fields[field.name]); !valid {
			writeFailure(writer, FailureSet{Schema: errInvalidRequest, Parameter: field.name})
			return
		}
	}
	value, err := routes.config.Service.SetItemScripts(request.Context(), session, item, choices)
	if err != nil {
		routes.failure(writer, err)
		return
	}
	writeNoStoreJSON(writer, http.StatusOK, value)
}

var mdmCataloguePresentationSchema = strictObject{fields: map[string]strictRule{
	"description": {kind: strictString}, "category": {kind: strictString}, "iconPNG": {kind: strictString},
}, required: required()}

func (routes mdmPackageCatalogueRoutes) setPresentation(writer http.ResponseWriter, request *http.Request) {
	item, valid := catalogueUUID(request, "itemId")
	if !valid || !routes.validMutation(request, "application/json") {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := routes.browser.authorizeRequest(writer, request)
	if !ok {
		return
	}
	fields, ok := readStrictBody(writer, request, mdmCataloguePresentationSchema, adminapi.CataloguePresentationLimitsV1().BodyBytes)
	if !ok {
		return
	}
	values := map[string]string{}
	for name, raw := range fields {
		value, valid := decodeJSONString(raw)
		if !valid {
			writeFailure(writer, FailureSet{Schema: errInvalidRequest, Parameter: name})
			return
		}
		values[name] = value
	}
	value, err := routes.config.Service.SetPresentation(request.Context(), session, item, values["description"], values["category"], values["iconPNG"])
	if err != nil {
		routes.failure(writer, err)
		return
	}
	writeNoStoreJSON(writer, http.StatusOK, value)
}

func (routes mdmPackageCatalogueRoutes) item(writer http.ResponseWriter, request *http.Request) {
	item, okItem := catalogueUUID(request, "itemId")
	if !routes.validRead(request, "revisionsBefore") || !okItem {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	var before *int64
	if text := request.URL.Query().Get("revisionsBefore"); request.URL.RawQuery != "" {
		value, err := strconv.ParseInt(text, 10, 32)
		if err != nil || value < 1 || strconv.FormatInt(value, 10) != text {
			writeFailure(writer, FailureSet{Schema: errInvalidRequest, Parameter: "revisionsBefore"})
			return
		}
		before = &value
	}
	session, ok := routes.browser.authorizeRequest(writer, request)
	if !ok {
		return
	}
	result, err := routes.config.Service.ReadItem(request.Context(), session, item, before)
	if err != nil {
		routes.failure(writer, err)
		return
	}
	writeNoStoreJSON(writer, http.StatusOK, result)
}

func (routes mdmPackageCatalogueRoutes) install(writer http.ResponseWriter, request *http.Request) {
	item, itemOK := catalogueUUID(request, "itemId")
	key, keyOK := exactNonEmptyVisibleHeader(request, "Idempotency-Key")
	if !itemOK || !keyOK || !appinstall.ValidIdempotencyKey(key) || !routes.validMutationTransport(request, "application/json") {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	fields, ok := routes.browser.strictBody(writer, request, mdmPackageCatalogueInstallSchema)
	if !ok {
		return
	}
	enrolmentText, valid := decodeJSONString(fields["enrolmentId"])
	if !valid || !canonicalUUID(enrolmentText) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest, Parameter: "enrolmentId"})
		return
	}
	revision := uuid.Nil
	if raw, present := fields["revisionId"]; present {
		text, valid := decodeJSONString(raw)
		if !valid || !canonicalUUID(text) {
			writeFailure(writer, FailureSet{Schema: errInvalidRequest, Parameter: "revisionId"})
			return
		}
		revision = uuid.MustParse(text)
	}
	session, ok := routes.browser.authorizeRequest(writer, request)
	if !ok {
		return
	}
	delivery, err := routes.config.Service.InstallOnMac(request.Context(), session, uuid.MustParse(enrolmentText), item, revision, key)
	if err != nil {
		routes.failure(writer, err)
		return
	}
	writeNoStoreJSON(writer, http.StatusAccepted, delivery)
}

func (routes mdmPackageCatalogueRoutes) uninstall(writer http.ResponseWriter, request *http.Request) {
	item, valid := catalogueUUID(request, "itemId")
	if !valid || !routes.validMutation(request, "application/json") {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := routes.browser.authorizeRequest(writer, request)
	if !ok {
		return
	}
	fields, ok := routes.browser.strictBody(writer, request, mdmPackageCatalogueUninstallSchema)
	if !ok {
		return
	}
	enrolment, valid := decodeJSONString(fields["enrolmentId"])
	if !valid || !canonicalUUID(enrolment) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest, Parameter: "enrolmentId"})
		return
	}
	asked, err := routes.config.Service.UninstallFromMac(request.Context(), session, item, uuid.MustParse(enrolment))
	if err != nil {
		routes.failure(writer, err)
		return
	}
	writeNoStoreJSON(writer, http.StatusAccepted, asked)
}

func (routes mdmPackageCatalogueRoutes) checkRelease(writer http.ResponseWriter, request *http.Request) {
	item, valid := catalogueUUID(request, "itemId")
	if !valid || !routes.validMutation(request, "application/json") {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	if _, ok := routes.browser.strictBody(writer, request, mdmPackageCatalogueEmptySchema); !ok {
		return
	}
	session, ok := routes.browser.authorizeRequest(writer, request)
	if !ok {
		return
	}
	result, err := routes.config.Service.CheckCuratedRelease(request.Context(), session, item)
	if err != nil {
		routes.failure(writer, err)
		return
	}
	writeNoStoreJSON(writer, http.StatusOK, result)
}

func (routes mdmPackageCatalogueRoutes) readCuratedPolicy(writer http.ResponseWriter, request *http.Request) {
	item, valid := catalogueUUID(request, "itemId")
	if !valid || !routes.validRead(request, "") {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := routes.browser.authorizeRequest(writer, request)
	if !ok {
		return
	}
	policy, err := routes.config.Service.ReadCuratedPolicy(request.Context(), session, item)
	if err != nil {
		routes.failure(writer, err)
		return
	}
	writeNoStoreJSON(writer, http.StatusOK, policy)
}

var mdmCatalogueCuratedPolicySchema = strictObject{fields: map[string]strictRule{
	"policy": {kind: strictString}, "curatedTitleId": {kind: strictString}, "expectedPolicyChangeId": {kind: strictNullableString},
}, required: required("policy", "curatedTitleId", "expectedPolicyChangeId")}

func (routes mdmPackageCatalogueRoutes) setCuratedPolicy(writer http.ResponseWriter, request *http.Request) {
	item, valid := catalogueUUID(request, "itemId")
	if !valid || !routes.validMutation(request, "application/json") {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := routes.browser.authorizeRequest(writer, request)
	if !ok {
		return
	}
	fields, ok := routes.browser.strictBody(writer, request, mdmCatalogueCuratedPolicySchema)
	if !ok {
		return
	}
	policy, validPolicy := decodeJSONString(fields["policy"])
	title, validTitle := decodeJSONString(fields["curatedTitleId"])
	var expected *string
	if !validPolicy || !validTitle || json.Unmarshal(fields["expectedPolicyChangeId"], &expected) != nil || (expected != nil && (!canonicalUUID(*expected) || *expected == uuid.Nil.String())) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	var change uuid.UUID
	if expected != nil {
		change = uuid.MustParse(*expected)
	}
	result, err := routes.config.Service.SetCuratedPolicy(request.Context(), session, item, policy, title, change)
	if err != nil {
		routes.failure(writer, err)
		return
	}
	writeNoStoreJSON(writer, http.StatusOK, result)
}

func (routes mdmPackageCatalogueRoutes) readReleaseSource(writer http.ResponseWriter, request *http.Request) {
	item, valid := catalogueUUID(request, "itemId")
	if !valid || !routes.validRead(request, "") {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := routes.browser.authorizeRequest(writer, request)
	if !ok {
		return
	}
	out, err := routes.config.Service.ReadReleaseSource(request.Context(), session, item)
	if err != nil {
		routes.failure(writer, err)
		return
	}
	writeNoStoreJSON(writer, http.StatusOK, out)
}

func (routes mdmPackageCatalogueRoutes) setReleaseSource(writer http.ResponseWriter, request *http.Request) {
	item, valid := catalogueUUID(request, "itemId")
	if !valid || !routes.validMutation(request, "application/json") {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	fields, ok := routes.browser.strictBody(writer, request, mdmPackageCatalogueReleaseSourceSchema)
	if !ok {
		return
	}
	source, valid := decodeJSONString(fields["sourceUrl"])
	if !valid {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest, Parameter: "sourceUrl"})
		return
	}
	var declared *[sha256.Size]byte
	if raw, present := fields["packageSha256"]; present {
		text, valid := decodeJSONString(raw)
		digest, ok := catalogueDigest(text)
		if !valid || !ok {
			writeFailure(writer, FailureSet{Schema: errInvalidRequest, Parameter: "packageSha256"})
			return
		}
		declared = &digest
	}
	session, ok := routes.browser.authorizeRequest(writer, request)
	if !ok {
		return
	}
	if err := routes.config.Service.SetReleaseSource(request.Context(), session, item, source, declared); err != nil {
		routes.failure(writer, err)
		return
	}
	writeNoStoreJSON(writer, http.StatusOK, struct{}{})
}

// contentDigest reads an optional RFC 9530 Content-Digest naming exactly one
// sha-256 value. Absent is nil; anything else malformed is not ok.
func contentDigest(request *http.Request) (*[sha256.Size]byte, bool) {
	if !headerPresent(request, "Content-Digest") {
		return nil, true
	}
	value, ok := exactSingletonHeaderValue(request, "Content-Digest")
	if !ok || !strings.HasPrefix(value, "sha-256=:") || !strings.HasSuffix(value, ":") {
		return nil, false
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSuffix(strings.TrimPrefix(value, "sha-256=:"), ":"))
	if err != nil || len(raw) != sha256.Size {
		return nil, false
	}
	var out [sha256.Size]byte
	copy(out[:], raw)
	return &out, true
}

func (routes mdmPackageCatalogueRoutes) upload(writer http.ResponseWriter, request *http.Request) {
	if value, ok := exactSingletonHeaderValue(request, "Content-Type"); ok && value == "application/json" {
		routes.importRevision(writer, request)
		return
	}
	item, okItem := catalogueUUID(request, "itemId")
	declared, okDigest := contentDigest(request)
	if !routes.validMutation(request, "application/octet-stream") || !okItem || !okDigest {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := routes.browser.authorizeRequest(writer, request)
	if !ok {
		return
	}
	body, restore := catalogueUploadBody(request, nil)
	revision, created, err := routes.config.Service.AdmitRevision(request.Context(), session, item, body, request.ContentLength, declared)
	restore()
	if err != nil {
		routes.failure(writer, err)
		return
	}
	status := http.StatusOK
	if created {
		status = http.StatusCreated
	}
	writeNoStoreJSON(writer, status, revision)
}

// importRevision admits a revision from a vendor HTTPS URL the server
// fetches; the service checks fresh authority before it fetches anything.
func (routes mdmPackageCatalogueRoutes) importRevision(writer http.ResponseWriter, request *http.Request) {
	item, okItem := catalogueUUID(request, "itemId")
	if !routes.validMutation(request, "application/json") || !okItem || headerPresent(request, "Content-Digest") {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	fields, ok := routes.browser.strictBody(writer, request, mdmPackageCatalogueImportSchema)
	if !ok {
		return
	}
	var source, curatedTitle string
	var valid bool
	if raw, curated := fields["curatedTitleId"]; curated {
		curatedTitle, valid = decodeJSONString(raw)
		if !valid || curatedTitle == "" || len(fields) != 1 {
			writeFailure(writer, FailureSet{Schema: errInvalidRequest, Parameter: "curatedTitleId"})
			return
		}
	} else if raw, saved := fields["savedSource"]; saved {
		if string(raw) != "true" || len(fields) != 1 {
			writeFailure(writer, FailureSet{Schema: errInvalidRequest, Parameter: "savedSource"})
			return
		}
	} else {
		source, valid = decodeJSONString(fields["sourceUrl"])
		if !valid || source == "" {
			writeFailure(writer, FailureSet{Schema: errInvalidRequest, Parameter: "sourceUrl"})
			return
		}
	}
	var declared *[sha256.Size]byte
	if raw, present := fields["packageSha256"]; present {
		text, valid := decodeJSONString(raw)
		digest, okDigest := catalogueDigest(text)
		if !valid || !okDigest {
			writeFailure(writer, FailureSet{Schema: errInvalidRequest, Parameter: "packageSha256"})
			return
		}
		declared = &digest
	}
	session, ok := routes.browser.authorizeRequest(writer, request)
	if !ok {
		return
	}
	var revision pkgcatalogue.Revision
	var created bool
	var err error
	switch {
	case curatedTitle != "":
		revision, created, err = routes.config.Service.ImportCuratedRevision(request.Context(), session, item, curatedTitle)
	case source != "":
		revision, created, err = routes.config.Service.ImportRevision(request.Context(), session, item, source, declared)
	default:
		revision, created, err = routes.config.Service.ImportSavedRelease(request.Context(), session, item)
	}
	if err != nil {
		routes.failure(writer, err)
		return
	}
	status := http.StatusOK
	if created {
		status = http.StatusCreated
	}
	writeNoStoreJSON(writer, status, revision)
}

// These are transport budgets, not package size bounds. The cap gives a
// full-size upload time to arrive at 2 MiB/s and also bounds undeclared lengths.
func catalogueUploadAllowance(length int64) time.Duration {
	const maximum = 75 * time.Minute
	return (BodyReadLimits{
		Base:                  DefaultBodyReadLimits().Base,
		MinimumBytesPerSecond: 2 << 20,
		UnknownLength:         maximum,
		Maximum:               maximum,
	}).allowance(length)
}

// catalogueUploadReader extends the deadline only when the service starts
// consuming the body, after its admission, authority and target checks. A
// refusal without a read keeps the ordinary deadline through body close.
type catalogueUploadReader struct {
	body      *deadlineBody
	allowance time.Duration
	started   bool
	extended  bool
	startErr  error
	ready     func() bool
}

func (r *catalogueUploadReader) Read(p []byte) (int, error) {
	if !r.started && (r.ready == nil || r.ready()) {
		r.started = true
		if deadline := time.Now().Add(r.allowance); deadline.After(r.body.deadline) {
			r.startErr = r.body.controller.SetReadDeadline(deadline)
			r.extended = r.startErr == nil
		}
	}
	if r.startErr != nil {
		return 0, r.startErr
	}
	return r.body.Read(p)
}

func (routes mdmPackageCatalogueRoutes) approve(writer http.ResponseWriter, request *http.Request) {
	session, item, revision, digest, ok := routes.approvalRequest(writer, request)
	if !ok {
		return
	}
	result, err := routes.config.Service.ApproveRevision(request.Context(), session, item, revision, digest)
	if err != nil {
		routes.failure(writer, err)
		return
	}
	writeNoStoreJSON(writer, http.StatusOK, result)
}

// approvalRequest reads a request that names one revision and its exact digest.
func (routes mdmPackageCatalogueRoutes) approvalRequest(writer http.ResponseWriter, request *http.Request) (session auth.Session, item, revision uuid.UUID, digest [sha256.Size]byte, ok bool) {
	item, okItem := catalogueUUID(request, "itemId")
	revision, okRevision := catalogueUUID(request, "revisionId")
	if !routes.validMutation(request, "application/json") || !okItem || !okRevision {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return session, item, revision, digest, false
	}
	fields, ok := routes.browser.strictBody(writer, request, mdmPackageCatalogueApprovalSchema)
	if !ok {
		return session, item, revision, digest, false
	}
	text, valid := decodeJSONString(fields["packageSha256"])
	digest, validDigest := catalogueDigest(text)
	if !valid || !validDigest {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest, Parameter: "packageSha256"})
		return session, item, revision, digest, false
	}
	session, ok = routes.browser.authorizeRequest(writer, request)
	return session, item, revision, digest, ok
}

func (routes mdmPackageCatalogueRoutes) retireItem(writer http.ResponseWriter, request *http.Request) {
	item, valid := catalogueUUID(request, "itemId")
	if !valid || !routes.validMutation(request, "application/json") {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	if _, ok := routes.browser.strictBody(writer, request, mdmPackageCatalogueEmptySchema); !ok {
		return
	}
	session, ok := routes.browser.authorizeRequest(writer, request)
	if !ok {
		return
	}
	result, err := routes.config.Service.RetireItem(request.Context(), session, item)
	if err != nil {
		routes.failure(writer, err)
		return
	}
	writeNoStoreJSON(writer, http.StatusOK, result)
}

func (routes mdmPackageCatalogueRoutes) retireRevision(writer http.ResponseWriter, request *http.Request) {
	item, okItem := catalogueUUID(request, "itemId")
	revision, okRevision := catalogueUUID(request, "revisionId")
	if !routes.validMutation(request, "application/json") || !okItem || !okRevision {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	fields, ok := routes.browser.strictBody(writer, request, mdmPackageCatalogueApprovalSchema)
	if !ok {
		return
	}
	text, valid := decodeJSONString(fields["packageSha256"])
	digest, validDigest := catalogueDigest(text)
	if !valid || !validDigest {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest, Parameter: "packageSha256"})
		return
	}
	session, ok := routes.browser.authorizeRequest(writer, request)
	if !ok {
		return
	}
	result, err := routes.config.Service.RetireRevision(request.Context(), session, item, revision, digest)
	if err != nil {
		routes.failure(writer, err)
		return
	}
	writeNoStoreJSON(writer, http.StatusOK, result)
}

func (routes mdmPackageCatalogueRoutes) promote(writer http.ResponseWriter, request *http.Request) {
	item, okItem := catalogueUUID(request, "itemId")
	if !routes.validMutation(request, "application/json") || !okItem {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	fields, ok := routes.browser.strictBody(writer, request, mdmPackageCataloguePromoteSchema)
	if !ok {
		return
	}
	revisionText, validRevision := decodeJSONString(fields["revisionId"])
	revision, err := canonicalid.Read(revisionText)
	if !validRevision || err != nil {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest, Parameter: "revisionId"})
		return
	}
	text, valid := decodeJSONString(fields["packageSha256"])
	digest, validDigest := catalogueDigest(text)
	if !valid || !validDigest {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest, Parameter: "packageSha256"})
		return
	}
	session, ok := routes.browser.authorizeRequest(writer, request)
	if !ok {
		return
	}
	result, err := routes.config.Service.PromoteRevision(request.Context(), session, item, revision, digest)
	if err != nil {
		routes.failure(writer, err)
		return
	}
	writeNoStoreJSON(writer, http.StatusOK, result)
}

// download serves the exact stored bytes of one revision to an authorised
// reader, as an attachment, never transformed or cached.
func (routes mdmPackageCatalogueRoutes) download(writer http.ResponseWriter, request *http.Request) {
	item, okItem := catalogueUUID(request, "itemId")
	revision, okRevision := catalogueUUID(request, "revisionId")
	if !routes.validRead(request, "") || !okItem || !okRevision {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := routes.browser.authorizeRequest(writer, request)
	if !ok {
		return
	}
	download, err := routes.config.Service.OpenRevision(request.Context(), session, item, revision)
	if err != nil {
		routes.failure(writer, err)
		return
	}
	defer func() { _ = download.Body.Close() }()
	header := writer.Header()
	header.Set("Content-Type", "application/octet-stream")
	header.Set("Content-Length", strconv.FormatInt(download.Size, 10))
	header.Set("Content-Disposition", `attachment; filename="`+revision.String()+`.pkg"`)
	header.Set("Content-Digest", "sha-256=:"+base64.StdEncoding.EncodeToString(download.SHA256[:])+":")
	header.Set("Cache-Control", "no-store")
	header.Set("X-Content-Type-Options", "nosniff")
	writer.WriteHeader(http.StatusOK)
	if copied, err := io.CopyN(writer, download.Body, download.Size); err != nil || copied != download.Size {
		panic(http.ErrAbortHandler)
	}
}

func (routes mdmPackageCatalogueRoutes) assignments(writer http.ResponseWriter, request *http.Request) {
	item, okItem := catalogueUUID(request, "itemId")
	if !routes.validRead(request, "") || !okItem {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := routes.browser.authorizeRequest(writer, request)
	if !ok {
		return
	}
	result, err := routes.config.Service.ReadAssignments(request.Context(), session, item)
	if err != nil {
		routes.failure(writer, err)
		return
	}
	writeNoStoreJSON(writer, http.StatusOK, result)
}

func (routes mdmPackageCatalogueRoutes) assign(writer http.ResponseWriter, request *http.Request) {
	item, okItem := catalogueUUID(request, "itemId")
	if !routes.validMutation(request, "application/json") || !okItem {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	fields, ok := routes.browser.strictBody(writer, request, mdmPackageCatalogueAssignSchema)
	if !ok {
		return
	}
	var input pkgcatalogue.AssignmentInput
	values := []*string{&input.TargetKind, &input.TargetID, &input.VersionPolicy, &input.RevisionID, &input.PrerequisiteItemID, &input.MinimumOSVersion, &input.Mode}
	for index, name := range []string{"targetKind", "targetId", "versionPolicy", "revisionId", "prerequisiteItemId", "minimumOsVersion", "mode"} {
		raw, present := fields[name]
		if !present {
			continue
		}
		value, valid := decodeJSONString(raw)
		if !valid || value == "" {
			writeFailure(writer, FailureSet{Schema: errInvalidRequest, Parameter: name})
			return
		}
		*values[index] = value
	}
	durations := []*int{&input.ReleaseDelayDays, &input.DeadlineDays}
	for index, name := range []string{"releaseDelayDays", "deadlineDays"} {
		if raw, present := fields[name]; present {
			value, err := strconv.Atoi(string(raw))
			if err != nil || value < 0 {
				writeFailure(writer, FailureSet{Schema: errInvalidRequest, Parameter: name})
				return
			}
			*durations[index] = value
		}
	}
	session, ok := routes.browser.authorizeRequest(writer, request)
	if !ok {
		return
	}
	result, created, err := routes.config.Service.SetAssignment(request.Context(), session, item, input)
	if err != nil {
		routes.failure(writer, err)
		return
	}
	status := http.StatusOK
	if created {
		status = http.StatusCreated
	}
	writeNoStoreJSON(writer, status, result)
}

func (routes mdmPackageCatalogueRoutes) withdraw(writer http.ResponseWriter, request *http.Request) {
	item, okItem := catalogueUUID(request, "itemId")
	assignment, okAssignment := catalogueUUID(request, "assignmentId")
	if !routes.validMutation(request, "application/json") || !okItem || !okAssignment {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	if _, ok := routes.browser.strictBody(writer, request, mdmPackageCatalogueEmptySchema); !ok {
		return
	}
	session, ok := routes.browser.authorizeRequest(writer, request)
	if !ok {
		return
	}
	result, err := routes.config.Service.WithdrawAssignment(request.Context(), session, item, assignment)
	if err != nil {
		routes.failure(writer, err)
		return
	}
	writeNoStoreJSON(writer, http.StatusOK, result)
}

func (routes mdmPackageCatalogueRoutes) assignmentStatus(writer http.ResponseWriter, request *http.Request) {
	item, okItem := catalogueUUID(request, "itemId")
	if !routes.validRead(request, "after") || !okItem {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	after := request.URL.Query().Get("after")
	if request.URL.RawQuery != "" && after == "" {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest, Parameter: "after"})
		return
	}
	session, ok := routes.browser.authorizeRequest(writer, request)
	if !ok {
		return
	}
	result, err := routes.config.Service.ReadAssignmentStatus(request.Context(), session, item, after)
	if err != nil {
		routes.failure(writer, err)
		return
	}
	writeNoStoreJSON(writer, http.StatusOK, result)
}

func (routes mdmPackageCatalogueRoutes) retryDeliveries(writer http.ResponseWriter, request *http.Request) {
	item, okItem := catalogueUUID(request, "itemId")
	if !routes.validMutation(request, "application/json") || !okItem {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	fields, ok := routes.browser.strictBody(writer, request, mdmPackageCatalogueRetrySchema)
	if !ok {
		return
	}
	var assignment uuid.UUID
	if raw, exists := fields["assignmentId"]; exists {
		text, _ := decodeJSONString(raw)
		id, err := parseCatalogueRetryID(text)
		if err != nil {
			writeFailure(writer, FailureSet{Schema: errInvalidRequest, Parameter: "assignmentId"})
			return
		}
		assignment = id
	}
	var texts []string
	if err := json.Unmarshal(fields["deliveryIds"], &texts); err != nil {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest, Parameter: "deliveryIds"})
		return
	}
	ids := make([]uuid.UUID, len(texts))
	for index, text := range texts {
		id, err := parseCatalogueRetryID(text)
		if err != nil {
			writeFailure(writer, FailureSet{Schema: errInvalidRequest, Parameter: "deliveryIds"})
			return
		}
		ids[index] = id
	}
	session, ok := routes.browser.authorizeRequest(writer, request)
	if !ok {
		return
	}
	reset, err := routes.config.Service.RetryDeliveries(request.Context(), session, item, assignment, ids)
	if err != nil {
		routes.failure(writer, err)
		return
	}
	writeNoStoreJSON(writer, http.StatusOK, map[string]int{"reset": reset})
}

func (routes mdmPackageCatalogueRoutes) retryScriptStep(writer http.ResponseWriter, request *http.Request) {
	item, okItem := catalogueUUID(request, "itemId")
	step, okStep := catalogueUUID(request, "stepId")
	if !routes.validMutation(request, "application/json") || !okItem || !okStep {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	if _, ok := routes.browser.strictBody(writer, request, strictObject{}); !ok {
		return
	}
	session, ok := routes.browser.authorizeRequest(writer, request)
	if !ok {
		return
	}
	reset, err := routes.config.Service.RetryScriptStep(request.Context(), session, item, step)
	if err != nil {
		routes.failure(writer, err)
		return
	}
	writeNoStoreJSON(writer, http.StatusOK, map[string]bool{"reset": reset})
}

func (routes mdmPackageCatalogueRoutes) scriptOutput(writer http.ResponseWriter, request *http.Request) {
	item, okItem := catalogueUUID(request, "itemId")
	step, okStep := catalogueUUID(request, "stepId")
	if !okItem || !okStep || request.URL.RawQuery != "" {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := routes.browser.authorizeRequest(writer, request)
	if !ok {
		return
	}
	output, err := routes.config.Service.ReadScriptOutput(request.Context(), session, item, step)
	if err != nil {
		routes.failure(writer, err)
		return
	}
	writeNoStoreJSON(writer, http.StatusOK, output)
}

func (routes mdmPackageCatalogueRoutes) macRequests(writer http.ResponseWriter, request *http.Request) {
	item, okItem := catalogueUUID(request, "itemId")
	if !okItem || !routes.validRead(request, "") {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := routes.browser.authorizeRequest(writer, request)
	if !ok {
		return
	}
	requests, err := routes.config.Service.ReadMacRequests(request.Context(), session, item)
	if err != nil {
		routes.failure(writer, err)
		return
	}
	writeNoStoreJSON(writer, http.StatusOK, requests)
}

func parseCatalogueRetryID(text string) (uuid.UUID, error) {
	id, err := canonicalid.Read(text)
	if err != nil {
		return uuid.Nil, pkgcatalogue.ErrInvalid
	}
	return id, nil
}

func (routes mdmPackageCatalogueRoutes) reconcile(writer http.ResponseWriter, request *http.Request) {
	item, okItem := catalogueUUID(request, "itemId")
	if !routes.validMutation(request, "application/json") || !okItem {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	fields, ok := routes.browser.strictBody(writer, request, mdmPackageCatalogueReconcileSchema)
	if !ok {
		return
	}
	after := ""
	if raw, present := fields["after"]; present {
		value, valid := decodeJSONString(raw)
		if !valid || value == "" {
			writeFailure(writer, FailureSet{Schema: errInvalidRequest, Parameter: "after"})
			return
		}
		after = value
	}
	session, ok := routes.browser.authorizeRequest(writer, request)
	if !ok {
		return
	}
	result, err := routes.config.Service.Reconcile(request.Context(), session, item, after)
	if err != nil {
		routes.failure(writer, err)
		return
	}
	writeNoStoreJSON(writer, http.StatusOK, result)
}

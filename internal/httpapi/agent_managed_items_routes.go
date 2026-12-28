package httpapi

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"strconv"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	catalogueprotocol "github.com/m7kni/brewmdm-protocol/go/catalogue"

	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/appsbooks"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue"
)

// AgentManagedItemsService is the Mac's half of managed-package self-service
// (#1573). The daemon's device session is the only authority: it lists what the
// Owner offered this Mac and submits a local user's request. It installs
// nothing; the server queues any MDM delivery.
type AgentManagedItemsService interface {
	DeviceSelfServiceCatalogue(context.Context, endpoint.SessionTokenDigest, pkgcatalogue.DeviceCatalogueQuery) (pkgcatalogue.DeviceSelfService, error)
	SubmitSelfServiceRequest(context.Context, endpoint.SessionTokenDigest, pkgcatalogue.DeviceRequestInput) (pkgcatalogue.SelfServiceRequest, bool, error)
	SubmitStoreRequest(context.Context, endpoint.SessionTokenDigest, pkgcatalogue.DeviceStoreRequestInput) (appsbooks.StoreRequest, bool, error)
}

// AgentManagedItemsRoutesConfig mounts the device-session routes.
type AgentManagedItemsRoutesConfig struct {
	Authority    AgentSessionAuthorizer
	Service      AgentManagedItemsService
	IngressBytes uint64
}

const (
	agentManagedItemsQueryPath    = "/agent/v1/catalogue/managed-items/query"
	agentManagedItemsRequestsPath = "/agent/v1/catalogue/managed-items/requests"
)

// MountAgentManagedItemsRoutes registers the two device-session routes.
func MountAgentManagedItemsRoutes(router chi.Router, config AgentManagedItemsRoutesConfig) error {
	if router == nil || config.Authority == nil || config.Service == nil || config.IngressBytes == 0 || config.IngressBytes >= uint64(math.MaxInt64) {
		return errors.New("complete agent managed item dependencies and ingress limit are required")
	}
	routes := agentManagedItemsRoutes{
		service: config.Service,
		body:    agentCatalogueRoutes{config: AgentCatalogueRoutesConfig{Authority: config.Authority, IngressBytes: config.IngressBytes}},
	}
	router.Post(agentManagedItemsQueryPath, routes.query)
	router.Post(agentManagedItemsRequestsPath, routes.request)
	return nil
}

type agentManagedItemsRoutes struct {
	service AgentManagedItemsService
	body    agentCatalogueRoutes
}

// managedCatalogueQueryV2 is the managed catalogue v2 query and page version.
// Version 1 stays served: a server answers each query in its own version.
const managedCatalogueQueryV2 uint64 = 2

// managedCatalogueQueryV3 adds licensed App Store items to the query and page,
// and is the version of their selection. Signed-package selections stay v1.
const managedCatalogueQueryV3 uint64 = 3

// managedCatalogueQueryV4 adds what the Mac has installed to each item of a
// version 3 page. Selections keep their versions.
const managedCatalogueQueryV4 uint64 = 4

var agentManagedItemsQuerySchema = strictObject{fields: map[string]strictRule{
	"schemaVersion": {kind: strictNumber}, "localUser": {kind: strictObjectKind, object: agentCatalogueLocalUserSchema},
	"search": {kind: strictString}, "category": {kind: strictString}, "cursor": {kind: strictString},
}, required: required("schemaVersion", "localUser")}

var agentManagedItemsRequestSchema = strictObject{fields: map[string]strictRule{
	"schemaVersion": {kind: strictNumber}, "source": {kind: strictString}, "itemId": {kind: strictString},
	"offerId": {kind: strictString}, "revisionId": {kind: strictString},
	"localUser": {kind: strictObjectKind, object: agentCatalogueLocalUserSchema},
	// revisionId belongs to a signed-package selection only; request checks it.
}, required: required("schemaVersion", "source", "itemId", "offerId", "localUser")}

func (routes agentManagedItemsRoutes) query(writer http.ResponseWriter, request *http.Request) {
	digest, fields, ok := routes.body.authorizedBody(writer, request, agentManagedItemsQuerySchema, false)
	if !ok {
		return
	}
	localUser, userOK := decodeAgentCatalogueLocalUser(fields["localUser"])
	search, _ := decodeJSONString(fields["search"])
	version, versionOK := decodeAgentCatalogueInteger(fields["schemaVersion"])
	versionOK = versionOK && version >= int64(catalogueprotocol.CatalogueV1FormatVersion) && version <= int64(managedCatalogueQueryV4)
	if !versionOK || !userOK || uint64(len(search)) > catalogueprotocol.CatalogueV1ManagedSearchUTF8BytesMaximum {
		agentSchemaFailure(writer)
		return
	}
	query := pkgcatalogue.DeviceCatalogueQuery{SchemaVersion: uint64(version), LocalUser: pkgcatalogue.DeviceLocalUser{UID: localUser.UID, AuditSessionID: localUser.AuditSessionID}, Search: search} // #nosec G115 -- the version is 1 to 4.
	// Version 1 has no category. A present one is a filter, never a browse, so an
	// empty, blank or untrimmed value is refused here like any invalid member.
	if raw, present := fields["category"]; present {
		category, _ := decodeJSONString(raw)
		if query.SchemaVersion < managedCatalogueQueryV2 ||
			!pkgcatalogue.ValidPresentationText(category, int(catalogueprotocol.CatalogueV1ManagedCategoryUTF8BytesMaximum), false) {
			agentSchemaFailure(writer)
			return
		}
		query.Category = category
	}
	if raw, present := fields["cursor"]; present {
		cursor, _ := decodeJSONString(raw)
		if !validManagedCursorText(cursor) {
			agentSchemaFailure(writer)
			return
		}
		query.Cursor = &cursor
	}
	result, err := routes.service.DeviceSelfServiceCatalogue(request.Context(), digest, query)
	if errors.Is(err, pkgcatalogue.ErrInvalid) && query.SchemaVersion >= managedCatalogueQueryV3 && query.Cursor == nil {
		// A Mac reads 400 on its first version 3 or 4 page as a server without that
		// version, and browses the one before it with less to show. This query is
		// valid, so what the service refused is its own fault.
		err = pkgcatalogue.ErrObjectUnavailable
	}
	if err != nil {
		writeAgentManagedItemsFailure(writer, err)
		return
	}
	writeManagedCataloguePage(writer, query.SchemaVersion, result)
}

func (routes agentManagedItemsRoutes) request(writer http.ResponseWriter, request *http.Request) {
	digest, fields, ok := routes.body.authorizedBody(writer, request, agentManagedItemsRequestSchema, true)
	if !ok {
		return
	}
	localUser, userOK := decodeAgentCatalogueLocalUser(fields["localUser"])
	source, sourceOK := decodeJSONString(fields["source"])
	item := decodeManagedItemID(fields["itemId"])
	offer := decodeManagedItemID(fields["offerId"])
	revision := decodeManagedItemID(fields["revisionId"])
	key, keyOK := exactNonEmptyVisibleHeader(request, "Idempotency-Key")
	if version, ok := decodeAgentCatalogueInteger(fields["schemaVersion"]); ok && version == int64(managedCatalogueQueryV3) {
		_, hasRevision := fields["revisionId"]
		if !userOK || !sourceOK || source != string(catalogueprotocol.ManagedCatalogueStoreSourceV3LicensedStore) || hasRevision ||
			item == uuid.Nil || offer == uuid.Nil || !keyOK || !validAgentIdempotencyKey(key) {
			agentSchemaFailure(writer)
			return
		}
		routes.storeRequest(writer, request, digest, item, offer, pkgcatalogue.DeviceLocalUser{UID: localUser.UID, AuditSessionID: localUser.AuditSessionID}, key)
		return
	}
	if !agentCatalogueSchemaVersion(fields["schemaVersion"]) || !userOK || !sourceOK || source != pkgcatalogue.SelfServiceSourceSignedPackage ||
		item == uuid.Nil || offer == uuid.Nil || revision == uuid.Nil || !keyOK || !validAgentIdempotencyKey(key) {
		agentSchemaFailure(writer)
		return
	}
	idempotency := sha256.Sum256([]byte("brewmdm.agent-managed-items.request.idempotency/v1\x00" + key))
	fingerprint := sha256.Sum256([]byte("brewmdm.agent-managed-items.request.request/v1\x00" + source + "\x00" + item.String() + "\x00" + offer.String() + "\x00" + revision.String() + "\x00" + strconv.FormatUint(localUser.UID, 10) + "\x00" + strconv.FormatInt(localUser.AuditSessionID, 10)))
	result, created, err := routes.service.SubmitSelfServiceRequest(request.Context(), digest, pkgcatalogue.DeviceRequestInput{
		ItemID: item, OfferID: offer, RevisionID: revision,
		LocalUser:         pkgcatalogue.DeviceLocalUser{UID: localUser.UID, AuditSessionID: localUser.AuditSessionID},
		IdempotencyDigest: idempotency[:], RequestFingerprint: fingerprint[:],
	})
	if err != nil {
		writeAgentManagedItemsFailure(writer, err)
		return
	}
	status := http.StatusOK
	if created {
		status = http.StatusCreated
	}
	summary, valid := managedRequestSummary(result)
	if !valid || summary.ItemID != item.String() || summary.OfferID != offer.String() || summary.RevisionID != revision.String() {
		writeAgentManagedItemsFailure(writer, pkgcatalogue.ErrObjectUnavailable)
		return
	}
	writeNoStoreJSON(writer, status, catalogueprotocol.ManagedCatalogueSelectionResultV1{
		SchemaVersion: catalogueprotocol.CatalogueV1FormatVersion, Request: summary,
	})
}

// storeRequest submits a licensed App Store selection. The fingerprint binds the
// key to the same source, item, offer and local user, as for a package.
func (routes agentManagedItemsRoutes) storeRequest(writer http.ResponseWriter, request *http.Request, digest endpoint.SessionTokenDigest, item, offer uuid.UUID, user pkgcatalogue.DeviceLocalUser, key string) {
	idempotency := sha256.Sum256([]byte("brewmdm.agent-managed-items.store-request.idempotency/v3\x00" + key))
	fingerprint := sha256.Sum256([]byte("brewmdm.agent-managed-items.store-request.request/v3\x00" + item.String() + "\x00" + offer.String() + "\x00" +
		strconv.FormatUint(user.UID, 10) + "\x00" + strconv.FormatInt(user.AuditSessionID, 10)))
	result, created, err := routes.service.SubmitStoreRequest(request.Context(), digest, pkgcatalogue.DeviceStoreRequestInput{
		ItemID: item, OfferID: offer, LocalUser: user, IdempotencyDigest: idempotency[:], RequestFingerprint: fingerprint[:],
	})
	if err != nil {
		writeAgentManagedItemsFailure(writer, err)
		return
	}
	summary, valid := managedStoreRequestSummary(result)
	if !valid || result.ItemID != item {
		writeAgentManagedItemsFailure(writer, pkgcatalogue.ErrObjectUnavailable)
		return
	}
	status := http.StatusOK
	if created {
		status = http.StatusCreated
	}
	writeNoStoreJSON(writer, status, catalogueprotocol.ManagedCatalogueStoreSelectionResultV3{SchemaVersion: managedCatalogueQueryV3, Request: summary})
}

func decodeManagedItemID(raw json.RawMessage) uuid.UUID {
	value, ok := decodeJSONString(raw)
	id, err := canonicalid.Read(value)
	if !ok || err != nil {
		return uuid.Nil
	}
	return id
}

// writeAgentManagedItemsFailure maps the closed service errors. A retriable
// device-authority change is the 503 the daemon already retries.
func writeAgentManagedItemsFailure(writer http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, pkgcatalogue.ErrInvalid):
		agentSchemaFailure(writer)
	case errors.Is(err, pkgcatalogue.ErrForbidden):
		agentAuthenticationFailure(writer)
	case errors.Is(err, pkgcatalogue.ErrNotFound):
		writeFailure(writer, FailureSet{Resource: err})
	case errors.Is(err, pkgcatalogue.ErrConflict):
		// The Mac's answer keeps the general cause: the reason is for administrators.
		writeFailure(writer, FailureSet{State: pkgcatalogue.ErrConflict})
	case errors.Is(err, pkgcatalogue.ErrSelfServiceQuota):
		writeFailure(writer, FailureSet{Budget: err})
	default:
		writeFailure(writer, FailureSet{Dependency: err})
	}
}

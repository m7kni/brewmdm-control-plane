package httpapi

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/appsbooks"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue"
	catalogueprotocol "github.com/m7kni/brewmdm-protocol/go/catalogue"
)

type agentManagedItemsFake struct {
	digest endpoint.SessionTokenDigest
	query  pkgcatalogue.DeviceCatalogueQuery
	page   pkgcatalogue.DeviceSelfService
	inputs []pkgcatalogue.DeviceRequestInput
	// storeInputs are the licensed App Store selections.
	storeInputs []pkgcatalogue.DeviceStoreRequestInput
	created     bool
	err         error
}

func (f *agentManagedItemsFake) DeviceSelfServiceCatalogue(_ context.Context, digest endpoint.SessionTokenDigest, query pkgcatalogue.DeviceCatalogueQuery) (pkgcatalogue.DeviceSelfService, error) {
	f.digest, f.query = digest, query
	return f.page, f.err
}

func (f *agentManagedItemsFake) SubmitSelfServiceRequest(_ context.Context, digest endpoint.SessionTokenDigest, input pkgcatalogue.DeviceRequestInput) (pkgcatalogue.SelfServiceRequest, bool, error) {
	f.digest = digest
	f.inputs = append(f.inputs, input)
	return managedRequestFixture(input.ItemID, input.OfferID, input.RevisionID), f.created, f.err
}

func managedRequestFixture(item, offer, revision uuid.UUID) pkgcatalogue.SelfServiceRequest {
	now := time.Date(2026, 12, 6, 0, 0, 0, 0, time.UTC)
	return pkgcatalogue.SelfServiceRequest{ID: "10000000-0000-4000-8000-000000000001", ItemID: item.String(), OfferID: offer.String(), RevisionID: revision.String(),
		Source: pkgcatalogue.SelfServiceSourceSignedPackage, TargetVersion: "1.2.3", State: pkgcatalogue.RequestAwaitingApproval, RequestedAt: now, StateAt: now,
		LocalUID: 501, DeviceID: uuid.NewString(), EnrolmentID: uuid.NewString()}
}

func (f *agentManagedItemsFake) SubmitStoreRequest(_ context.Context, digest endpoint.SessionTokenDigest, input pkgcatalogue.DeviceStoreRequestInput) (appsbooks.StoreRequest, bool, error) {
	f.digest = digest
	f.storeInputs = append(f.storeInputs, input)
	now := time.Date(2026, 12, 23, 0, 0, 0, 0, time.UTC)
	return appsbooks.StoreRequest{ID: uuid.New(), ItemID: input.ItemID, OfferID: input.OfferID, AppStoreID: "123456",
		RequestedAt: now, State: appsbooks.StoreRequestQueued, StateAt: now}, f.created, f.err
}

const managedUserWire = `"localUser":{"kind":"local-macos-user","uid":501,"auditSessionId":7}`

func sendManagedItems(t *testing.T, service *agentManagedItemsFake, path, body, key string) (*httptest.ResponseRecorder, []byte) {
	t.Helper()
	router := chi.NewRouter()
	if err := MountAgentManagedItemsRoutes(router, AgentManagedItemsRoutesConfig{Authority: &agentCatalogueAuthorityFake{}, Service: service, IngressBytes: 4096}); err != nil {
		t.Fatal(err)
	}
	request, token := agentCatalogueRequest(http.MethodPost, path, []byte(body))
	if key != "" {
		request.Header.Set("Idempotency-Key", key)
	}
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	return response, token
}

// The device session is the only authority. The body names the displayed
// selection and local user, never a device or enrolment. A source the server
// does not offer (a cask included) never reaches the service.
func TestAgentManagedItemsRoutes(t *testing.T) {
	t.Parallel()
	item, offer, revision := uuid.New(), uuid.New(), uuid.New()
	const user = managedUserWire
	submit := `{"schemaVersion":1,"source":"signed-package","itemId":"` + item.String() + `","offerId":"` + offer.String() + `","revisionId":"` + revision.String() + `",` + user + `}`
	send := func(service *agentManagedItemsFake, path, body, key string) (*httptest.ResponseRecorder, []byte) {
		t.Helper()
		return sendManagedItems(t, service, path, body, key)
	}
	service := &agentManagedItemsFake{created: true, page: pkgcatalogue.DeviceSelfService{Items: []pkgcatalogue.DeviceOfferedItem{{
		ItemID: item.String(), OfferID: offer.String(), RevisionID: revision.String(), Source: pkgcatalogue.SelfServiceSourceSignedPackage,
		DisplayName: "Fixture", TargetVersion: "1.2.3", Approval: pkgcatalogue.ApprovalRequired, RequestAvailable: true,
	}}}}
	response, token := send(service, agentManagedItemsQueryPath, `{"schemaVersion":1,`+user+`}`, "")
	var listed catalogueprotocol.ManagedCatalogueQueryResponseV1
	if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &listed) != nil || listed.SchemaVersion != 1 || len(listed.Items) != 1 ||
		listed.Items[0].ItemID != item.String() || !listed.Items[0].RequestAvailable || listed.Items[0].Request != nil || listed.NextCursor != nil ||
		!bytes.Equal(service.digest, token) || service.query.LocalUser.UID != 501 || service.query.LocalUser.AuditSessionID != 7 {
		t.Fatalf("query = %d %s user %+v", response.Code, response.Body, service.query.LocalUser)
	}
	created, _ := send(service, agentManagedItemsRequestsPath, submit, "1234567890abcdef")
	var selection catalogueprotocol.ManagedCatalogueSelectionResultV1
	decoder := json.NewDecoder(bytes.NewReader(created.Body.Bytes()))
	decoder.DisallowUnknownFields()
	if created.Code != http.StatusCreated || decoder.Decode(&selection) != nil || selection.SchemaVersion != catalogueprotocol.CatalogueV1FormatVersion ||
		selection.Request.ItemID != item.String() || selection.Request.OfferID != offer.String() || selection.Request.RevisionID != revision.String() ||
		len(service.inputs) != 1 || service.inputs[0].ItemID != item || service.inputs[0].OfferID != offer || service.inputs[0].RevisionID != revision {
		t.Fatalf("submit = %d %s", created.Code, created.Body)
	}
	service.created = false
	if response, _ := send(service, agentManagedItemsRequestsPath, submit, "1234567890abcdef"); response.Code != http.StatusOK || len(service.inputs) != 2 ||
		!bytes.Equal(created.Body.Bytes(), response.Body.Bytes()) || !bytes.Equal(service.inputs[0].IdempotencyDigest, service.inputs[1].IdempotencyDigest) ||
		!bytes.Equal(service.inputs[0].RequestFingerprint, service.inputs[1].RequestFingerprint) {
		t.Fatalf("a retry is not the same submission: %d", response.Code)
	}
	for name, body := range map[string]string{
		"a cask":                 strings.Replace(submit, `"signed-package"`, `"cask"`, 1),
		"a caller-chosen device": strings.Replace(submit, user, `"deviceId":"`+uuid.NewString()+`",`+user, 1),
		"no item":                strings.Replace(submit, `"itemId":"`+item.String()+`",`, "", 1),
		"no offer":               strings.Replace(submit, `"offerId":"`+offer.String()+`",`, "", 1),
		"no revision":            strings.Replace(submit, `"revisionId":"`+revision.String()+`",`, "", 1),
		"malformed offer":        strings.Replace(submit, offer.String(), "invalid", 1),
		"nil revision":           strings.Replace(submit, revision.String(), uuid.Nil.String(), 1),
	} {
		if response, _ := send(service, agentManagedItemsRequestsPath, body, "1234567890abcdef"); response.Code != http.StatusBadRequest || len(service.inputs) != 2 {
			t.Errorf("%s = %d, calls %d; want 400 before the service", name, response.Code, len(service.inputs))
		}
	}
	if response, _ := send(service, agentManagedItemsRequestsPath, submit, ""); response.Code != http.StatusBadRequest || len(service.inputs) != 2 {
		t.Errorf("no Idempotency-Key = %d", response.Code)
	}
	for err, want := range map[error]int{pkgcatalogue.ErrNotFound: 404, pkgcatalogue.ErrConflict: 409, pkgcatalogue.ErrForbidden: 401, pkgcatalogue.ErrSelfServiceQuota: 429, pkgcatalogue.ErrDeviceRetry: 503, pkgcatalogue.ErrDeliveryUnavailable: 503} {
		if response, _ := send(&agentManagedItemsFake{err: err}, agentManagedItemsRequestsPath, submit, "1234567890abcdef"); response.Code != want {
			t.Errorf("%v = %d, want %d", err, response.Code, want)
		}
	}
}

// Only a version 3 query lists App Store items, and only a version 3 selection
// requests one. An older agent's page never gains a member it would refuse.
func TestManagedCatalogueServesStoreItemsInVersion3Only(t *testing.T) {
	t.Parallel()
	item, offer := uuid.New(), uuid.New()
	service := &agentManagedItemsFake{created: true, page: pkgcatalogue.DeviceSelfService{StoreItems: []appsbooks.StoreOffer{{
		ItemID: item, OfferID: offer, Asset: appsbooks.Asset{AdamID: "123456", PricingParam: "STDQ"}, DisplayName: "Fixture", RequestAvailable: true,
	}}}}
	for version, want := range map[string]bool{"1": false, "2": false, "3": true} {
		response, _ := sendManagedItems(t, service, agentManagedItemsQueryPath, `{"schemaVersion":`+version+`,`+managedUserWire+`}`, "")
		if response.Code != http.StatusOK || strings.Contains(response.Body.String(), item.String()) != want || strings.Contains(response.Body.String(), "storeItems") != want {
			t.Errorf("version %s page = %d %s", version, response.Code, response.Body)
		}
	}
	selection := func(version, source, extra string) string {
		return `{"schemaVersion":` + version + `,"source":"` + source + `","itemId":"` + item.String() + `","offerId":"` + offer.String() + `",` + extra + managedUserWire + `}`
	}
	revision := `"revisionId":"` + uuid.NewString() + `",`
	response, _ := sendManagedItems(t, service, agentManagedItemsRequestsPath, selection("3", "licensed-store", ""), "1234567890abcdef")
	var result catalogueprotocol.ManagedCatalogueStoreSelectionResultV3
	if response.Code != http.StatusCreated || json.Unmarshal(response.Body.Bytes(), &result) != nil || result.SchemaVersion != 3 ||
		result.Request.ItemID != item.String() || result.Request.OfferID != offer.String() || len(service.storeInputs) != 1 || service.storeInputs[0].LocalUser.UID != 501 {
		t.Fatalf("store selection = %d %s", response.Code, response.Body)
	}
	service.created = false
	if response, _ := sendManagedItems(t, service, agentManagedItemsRequestsPath, selection("3", "licensed-store", ""), "1234567890abcdef"); response.Code != http.StatusOK || len(service.storeInputs) != 2 ||
		!bytes.Equal(service.storeInputs[0].IdempotencyDigest, service.storeInputs[1].IdempotencyDigest) || !bytes.Equal(service.storeInputs[0].RequestFingerprint, service.storeInputs[1].RequestFingerprint) {
		t.Fatalf("a retry is not the same submission: %d", response.Code)
	}
	for err, want := range map[error]int{pkgcatalogue.ErrNotFound: 404, pkgcatalogue.ErrConflict: 409, pkgcatalogue.ErrForbidden: 401, pkgcatalogue.ErrSelfServiceQuota: 429, pkgcatalogue.ErrDeviceRetry: 503, pkgcatalogue.ErrDeliveryUnavailable: 503} {
		if response, _ := sendManagedItems(t, &agentManagedItemsFake{err: err}, agentManagedItemsRequestsPath, selection("3", "licensed-store", ""), "1234567890abcdef"); response.Code != want {
			t.Errorf("%v = %d, want %d", err, response.Code, want)
		}
	}
	for name, body := range map[string]string{
		"a caller-chosen device":             strings.Replace(selection("3", "licensed-store", ""), managedUserWire, `"deviceId":"`+uuid.NewString()+`",`+managedUserWire, 1),
		"store source in version 1":          selection("1", "licensed-store", revision),
		"package source in version 3":        selection("3", "signed-package", revision),
		"revision on a store selection":      selection("3", "licensed-store", revision),
		"package selection with no revision": selection("1", "signed-package", ""),
		"store selection in version 2":       selection("2", "licensed-store", ""),
	} {
		response, _ := sendManagedItems(t, service, agentManagedItemsRequestsPath, body, "1234567890abcdef")
		if response.Code != http.StatusBadRequest || len(service.storeInputs) != 2 || len(service.inputs) != 0 {
			t.Errorf("%s = %d", name, response.Code)
		}
	}
}

// A Mac takes 400 on its first version 3 or 4 page for a server without that
// version and then shows less, without a word. So no failure behind a valid
// first query may be a 400. A refused cursor stays one: the Mac starts again.
func TestManagedCatalogueFirstVersion3PageIsNever400(t *testing.T) {
	t.Parallel()
	for _, version := range []string{"3", "4"} {
		t.Run("version "+version, func(t *testing.T) {
			t.Parallel()
			firstManagedPageIsNever400(t, `{"schemaVersion":`+version+`,`+managedUserWire)
		})
	}
}

func firstManagedPageIsNever400(t *testing.T, first string) {
	t.Helper()
	for name, body := range map[string]string{
		"browse":           first + `}`,
		"blank search":     first + `,"search":"  "}`,
		"NUL search":       first + `,"search":"\u0000"}`,
		"longest search":   first + `,"search":"` + strings.Repeat(`\u0001`, int(catalogueprotocol.CatalogueV1ManagedSearchUTF8BytesMaximum)) + `"}`,
		"longest category": first + `,"category":"` + strings.Repeat("c", int(catalogueprotocol.CatalogueV1ManagedCategoryUTF8BytesMaximum)) + `"}`,
	} {
		for _, err := range []error{nil, pkgcatalogue.ErrInvalid, pkgcatalogue.ErrNotFound, pkgcatalogue.ErrObjectUnavailable, pkgcatalogue.ErrDeviceRetry} {
			response, _ := sendManagedItems(t, &agentManagedItemsFake{err: err}, agentManagedItemsQueryPath, body, "")
			if response.Code == http.StatusBadRequest || (response.Code == http.StatusOK) != (err == nil) {
				t.Errorf("%s with %v = %d %s", name, err, response.Code, response.Body)
			}
		}
	}
	cursor := base64.RawURLEncoding.EncodeToString(make([]byte, base64.RawURLEncoding.DecodedLen(int(catalogueprotocol.CatalogueV1ManagedCursorUTF8Bytes))))
	for name, body := range map[string]string{
		"refused cursor": first + `,"cursor":"` + cursor + `"}`,
		"version 2":      `{"schemaVersion":2,` + managedUserWire + `}`,
	} {
		if response, _ := sendManagedItems(t, &agentManagedItemsFake{err: pkgcatalogue.ErrInvalid}, agentManagedItemsQueryPath, body, ""); response.Code != http.StatusBadRequest {
			t.Errorf("%s = %d, want 400", name, response.Code)
		}
	}
}

// Apple's name can be longer than the wire allows. The item is still listed.
func TestManagedCatalogueListsAStoreItemWithALongName(t *testing.T) {
	t.Parallel()
	long := &agentManagedItemsFake{page: pkgcatalogue.DeviceSelfService{StoreItems: []appsbooks.StoreOffer{{ItemID: uuid.New(), OfferID: uuid.New(),
		Asset: appsbooks.Asset{AdamID: "123456", PricingParam: "STDQ"}, DisplayName: strings.Repeat("n", 5000)}}}}
	if response, _ := sendManagedItems(t, long, agentManagedItemsQueryPath, `{"schemaVersion":3,`+managedUserWire+`}`, ""); response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"displayName":"123456"`) {
		t.Errorf("long name = %d %s", response.Code, response.Body)
	}
}

func TestManagedCatalogueQueryRejectsUnboundedOrUnclosedInput(t *testing.T) {
	t.Parallel()
	base := `{"schemaVersion":1,` + managedUserWire
	for name, suffix := range map[string]string{
		"empty cursor":      `,"cursor":""`,
		"null cursor":       `,"cursor":null`,
		"non-alphabet":      `,"cursor":"` + strings.Repeat("!", int(catalogueprotocol.CatalogueV1ManagedCursorUTF8Bytes)) + `"`,
		"null search":       `,"search":null`,
		"duplicate search":  `,"search":"one","search":"two"`,
		"caller page size":  `,"pageSize":1`,
		"caller enrolment":  `,"enrolmentId":"fixture"`,
		"long UTF-8 search": `,"search":"` + strings.Repeat("é", int(catalogueprotocol.CatalogueV1ManagedSearchUTF8BytesMaximum)/2+1) + `"`,
	} {
		service := &agentManagedItemsFake{}
		response, _ := sendManagedItems(t, service, agentManagedItemsQueryPath, base+suffix+`}`, "")
		if response.Code != http.StatusBadRequest || service.digest != nil {
			t.Errorf("%s: query accepted, code %d", name, response.Code)
		}
	}
	service := &agentManagedItemsFake{}
	response, _ := sendManagedItems(t, service, agentManagedItemsQueryPath, base+`,"search":"   "}`, "")
	if response.Code != http.StatusOK || response.Body.String() != `{"schemaVersion":1,"items":[],"nextCursor":null}` {
		t.Fatalf("empty page = %d %s", response.Code, response.Body)
	}
}

func TestManagedCatalogueMaximumEncodedFrame(t *testing.T) {
	t.Parallel()
	const pageSize = int(catalogueprotocol.CatalogueV1ManagedPageSizeMaximum)
	// Go JSON expands '<' to six bytes. Exercise all four variable admitted
	// text fields at that expansion, with a full rejection reason and a cursor.
	text := strings.Repeat("<", int(catalogueprotocol.CatalogueV1ManagedTextUTF8BytesMaximum))
	reason := strings.Repeat("<", int(catalogueprotocol.CatalogueV1RejectionReasonUTF8BytesMaximum))
	cursor := strings.Repeat("A", int(catalogueprotocol.CatalogueV1ManagedCursorUTF8Bytes))
	if _, err := base64.RawURLEncoding.Strict().DecodeString(cursor); err != nil {
		t.Fatal(err)
	}
	service := &agentManagedItemsFake{page: pkgcatalogue.DeviceSelfService{NextCursor: &cursor}}
	for range pageSize {
		item, offer, revision := uuid.New(), uuid.New(), uuid.New()
		request := managedRequestFixture(item, offer, revision)
		request.ID = uuid.NewString()
		request.TargetVersion, request.State, request.Reason = text, pkgcatalogue.RequestRejected, &reason
		request.RequestedAt = time.Date(9999, 12, 31, 23, 59, 59, 999999999, time.UTC)
		request.StateAt = request.RequestedAt
		service.page.Items = append(service.page.Items, pkgcatalogue.DeviceOfferedItem{
			ItemID: item.String(), OfferID: offer.String(), RevisionID: revision.String(), Source: pkgcatalogue.SelfServiceSourceSignedPackage,
			DisplayName: text, TargetVersion: text, Approval: pkgcatalogue.ApprovalNotRequired, Request: &request,
		})
	}
	query := catalogueprotocol.ManagedCatalogueQueryRequestV1{SchemaVersion: catalogueprotocol.CatalogueV1FormatVersion,
		LocalUser: catalogueprotocol.CatalogueLocalMacOSUserV1{Kind: "local-macos-user", UID: 501, AuditSessionID: 7}}
	body, err := json.Marshal(query)
	if err != nil {
		t.Fatal(err)
	}
	response, _ := sendManagedItems(t, service, agentManagedItemsQueryPath, string(body), "")
	if response.Code != http.StatusOK || response.Body.Len() > int(catalogueprotocol.CatalogueV1ManagedPageResponseBytesMaximum) || response.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("frame: status %d, %d bytes under bound %d", response.Code, response.Body.Len(), catalogueprotocol.CatalogueV1ManagedPageResponseBytesMaximum)
	}
	var page catalogueprotocol.ManagedCatalogueQueryResponseV1
	decoder := json.NewDecoder(response.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&page); err != nil || page.SchemaVersion != query.SchemaVersion || len(page.Items) != pageSize || page.NextCursor == nil || *page.NextCursor != cursor {
		t.Fatalf("typed frame: version %d, %d items, cursor %v, error %v", page.SchemaVersion, len(page.Items), page.NextCursor, err)
	}
	for i, item := range page.Items {
		if item.ItemID != service.page.Items[i].ItemID || item.DisplayName != text || item.TargetVersion != text || item.Request == nil || item.Request.TargetVersion != text || item.Request.Reason == nil || *item.Request.Reason != reason {
			t.Fatalf("frame item %d lost its identity or its full text", i)
		}
	}

	service.page.Items = append(service.page.Items, service.page.Items[0])
	response, _ = sendManagedItems(t, service, agentManagedItemsQueryPath, string(body), "")
	if response.Code != http.StatusServiceUnavailable || strings.Contains(response.Body.String(), service.page.Items[0].ItemID) {
		t.Errorf("oversized page escaped: status %d, size %d", response.Code, response.Body.Len())
	}
}

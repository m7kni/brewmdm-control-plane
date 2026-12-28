package httpapi

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/appsbooks"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue/observation"
	catalogueprotocol "github.com/m7kni/brewmdm-protocol/go/catalogue"
)

func offeredFromV4(t *testing.T, item catalogueprotocol.ManagedCatalogueItemV4) pkgcatalogue.DeviceOfferedItem {
	t.Helper()
	entry := offeredFromV2(t, catalogueprotocol.ManagedCatalogueItemV2{ItemID: item.ItemID, DisplayName: item.DisplayName, OfferID: item.OfferID, RevisionID: item.RevisionID,
		TargetVersion: item.TargetVersion, Approval: item.Approval, RequestAvailable: item.RequestAvailable, Request: item.Request,
		Description: item.Description, Category: item.Category, IconPNG: item.IconPNG})
	entry.InstallState = string(item.InstallState)
	if item.InstalledVersion != nil {
		entry.InstalledVersion = *item.InstalledVersion
	}
	return entry
}

func storeOfferFromV4(t *testing.T, item catalogueprotocol.ManagedCatalogueStoreItemV4) appsbooks.StoreOffer {
	t.Helper()
	entry := appsbooks.StoreOffer{ItemID: uuid.MustParse(item.ItemID), OfferID: uuid.MustParse(item.OfferID), Asset: appsbooks.Asset{AdamID: item.AppStoreID, PricingParam: "STDQ"},
		DisplayName: item.DisplayName, RequestAvailable: item.RequestAvailable, InstallState: string(item.InstallState)}
	if item.InstalledVersion != nil {
		entry.InstalledVersion = *item.InstalledVersion
	}
	if item.Request != nil {
		requestedAt, err := time.Parse(time.RFC3339Nano, item.Request.RequestedAt)
		if err != nil {
			t.Fatal(err)
		}
		stateAt, err := time.Parse(time.RFC3339Nano, item.Request.StateAt)
		if err != nil {
			t.Fatal(err)
		}
		entry.Request = &appsbooks.StoreRequest{ID: uuid.MustParse(item.Request.ID), ItemID: uuid.MustParse(item.Request.ItemID), OfferID: uuid.MustParse(item.Request.OfferID),
			AppStoreID: item.Request.AppStoreID, RequestedAt: requestedAt, State: string(item.Request.State), StateAt: stateAt, Reason: item.Request.Reason}
	}
	return entry
}

// #406: a schemaVersion 4 query gets the protocol's v4 page. This server holds no
// presentation for an App Store app, so those optional members are left out.
func TestManagedCatalogueV4AnswersTheProtocolVectorPage(t *testing.T) {
	t.Parallel()
	vector := readManagedCatalogueVector(t, "managed-catalogue-v4.json")
	var page catalogueprotocol.ManagedCatalogueQueryResponseV4
	if err := json.Unmarshal(vector.QueryResponse, &page); err != nil || len(page.Items) == 0 || len(page.StoreItems) == 0 {
		t.Fatalf("vector page: %v", err)
	}
	service := &agentManagedItemsFake{page: pkgcatalogue.DeviceSelfService{NextCursor: page.NextCursor}}
	for _, item := range page.Items {
		service.page.Items = append(service.page.Items, offeredFromV4(t, item))
	}
	for _, item := range page.StoreItems {
		service.page.StoreItems = append(service.page.StoreItems, storeOfferFromV4(t, item))
	}
	want := genericJSON(t, vector.QueryResponse).(map[string]any)
	for _, item := range want["storeItems"].([]any) {
		for _, member := range []string{"description", "category", "iconPng"} {
			delete(item.(map[string]any), member)
		}
	}
	response, _ := sendManagedItems(t, service, agentManagedItemsQueryPath, string(vector.QueryRequest), "")
	if response.Code != http.StatusOK || !reflect.DeepEqual(genericJSON(t, response.Body.Bytes()), any(want)) {
		t.Fatalf("v4 page = %d %s", response.Code, response.Body)
	}
	if service.query.SchemaVersion != 4 || service.query.Category != "Productivity" {
		t.Fatalf("service query = %+v", service.query)
	}
}

// Every v4 case in the protocol vector is served or refused as the vector says.
// A record that contradicts itself fails the page without data. The server never
// sends an empty or overlong installed version: it leaves it out.
func TestManagedCatalogueV4CasesFollowTheProtocolVector(t *testing.T) {
	t.Parallel()
	seen := map[string]int{}
	for _, c := range readManagedCatalogueVector(t, "managed-catalogue-v4.json").Cases {
		service := &agentManagedItemsFake{}
		body, list := `{"schemaVersion":4,`+managedUserWire+`}`, "items"
		switch c.Record {
		case "queryRequest":
			body = string(c.Value)
		case "item":
			var item catalogueprotocol.ManagedCatalogueItemV4
			if err := json.Unmarshal(c.Value, &item); err != nil {
				t.Fatal(err)
			}
			service.page.Items = []pkgcatalogue.DeviceOfferedItem{offeredFromV4(t, item)}
		case "storeItem":
			var item catalogueprotocol.ManagedCatalogueStoreItemV4
			if err := json.Unmarshal(c.Value, &item); err != nil {
				t.Fatal(err)
			}
			service.page.StoreItems, list = []appsbooks.StoreOffer{storeOfferFromV4(t, item)}, "storeItems"
		case "queryResponse":
			continue // Whole pages of another shape, which the typed response cannot take.
		default:
			t.Fatalf("%s: unknown record %q", c.Name, c.Record)
		}
		seen[c.Record+" "+c.Outcome]++
		response, _ := sendManagedItems(t, service, agentManagedItemsQueryPath, body, "")
		if c.Record == "queryRequest" {
			if want := map[string]int{"accept": http.StatusOK, "refuse": http.StatusBadRequest}[c.Outcome]; response.Code != want {
				t.Errorf("%s = %d, want %d", c.Name, response.Code, want)
			}
			continue
		}
		want := genericJSON(t, c.Value).(map[string]any)
		version, present := want["installedVersion"]
		text, _ := version.(string)
		omitted := present && (text == "" || uint64(len(text)) > catalogueprotocol.CatalogueV1ManagedTextUTF8BytesMaximum)
		if c.Outcome == "refuse" && !omitted {
			if response.Code != http.StatusServiceUnavailable || strings.Contains(response.Body.String(), want["itemId"].(string)) {
				t.Errorf("%s = %d %s, want a page failure", c.Name, response.Code, response.Body)
			}
			continue
		}
		if omitted {
			delete(want, "installedVersion")
		}
		var page map[string]json.RawMessage
		if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &page) != nil || !reflect.DeepEqual(genericJSON(t, page[list]), any([]any{want})) {
			t.Errorf("%s = %d %s", c.Name, response.Code, response.Body)
		}
	}
	for _, kind := range []string{"item accept", "item refuse", "storeItem accept", "storeItem refuse", "queryRequest accept", "queryRequest refuse"} {
		if seen[kind] == 0 {
			t.Errorf("the vector has no %s case", kind)
		}
	}
}

// A version before 4 says nothing of what the Mac has, whatever the service read.
func TestManagedCatalogueInstallStateIsInVersion4Only(t *testing.T) {
	t.Parallel()
	entry := pkgcatalogue.DeviceOfferedItem{ItemID: uuid.NewString(), OfferID: uuid.NewString(), RevisionID: uuid.NewString(), Source: pkgcatalogue.SelfServiceSourceSignedPackage,
		DisplayName: "Fixture", TargetVersion: "1.2.3", Approval: pkgcatalogue.ApprovalRequired, InstallState: observation.StateUpToDate, InstalledVersion: "1.2.3"}
	store := appsbooks.StoreOffer{ItemID: uuid.New(), OfferID: uuid.New(), Asset: appsbooks.Asset{AdamID: "123456", PricingParam: "STDQ"}, DisplayName: "Fixture",
		InstallState: observation.StateUpToDate, InstalledVersion: "3.4"}
	service := &agentManagedItemsFake{page: pkgcatalogue.DeviceSelfService{Items: []pkgcatalogue.DeviceOfferedItem{entry}, StoreItems: []appsbooks.StoreOffer{store}}}
	for version, want := range map[string]int{"1": 0, "2": 0, "3": 0, "4": 2} {
		response, _ := sendManagedItems(t, service, agentManagedItemsQueryPath, `{"schemaVersion":`+version+`,`+managedUserWire+`}`, "")
		if response.Code != http.StatusOK || bytes.Count(response.Body.Bytes(), []byte("installState")) != want || bytes.Count(response.Body.Bytes(), []byte("installedVersion")) != want {
			t.Errorf("version %s page = %d %s; want %d install states", version, response.Code, response.Body, want)
		}
	}
}

// A full v4 page with every member at its bound is within the v4 frame bound.
func TestManagedCatalogueV4MaximumEncodedFrame(t *testing.T) {
	t.Parallel()
	var icon []byte
	for _, c := range readManagedCatalogueV2Vector(t).Cases {
		var item catalogueprotocol.ManagedCatalogueItemV2
		if c.Name == "icon at the PNG byte limit" && json.Unmarshal(c.Value, &item) == nil && item.IconPNG != nil {
			icon, _ = base64.StdEncoding.DecodeString(*item.IconPNG)
		}
	}
	if uint64(len(icon)) != catalogueprotocol.CatalogueV1ManagedIconPngBytesMaximum {
		t.Fatalf("vector icon at the byte limit has %d bytes", len(icon))
	}
	const pageSize = int(catalogueprotocol.CatalogueV1ManagedPageSizeMaximum)
	fill := func(bound uint64) string { return strings.Repeat("<", int(bound)) } // #nosec G115 -- published bounds.
	text, reason := fill(catalogueprotocol.CatalogueV1ManagedTextUTF8BytesMaximum), fill(catalogueprotocol.CatalogueV1RejectionReasonUTF8BytesMaximum)
	cursor := strings.Repeat("A", int(catalogueprotocol.CatalogueV1ManagedCursorUTF8Bytes))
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
			Description: fill(catalogueprotocol.CatalogueV1ManagedDescriptionUTF8BytesMaximum), Category: fill(catalogueprotocol.CatalogueV1ManagedCategoryUTF8BytesMaximum), IconPNG: icon,
			InstallState: observation.StateUpdateAvailable, InstalledVersion: text,
		})
	}
	response, _ := sendManagedItems(t, service, agentManagedItemsQueryPath, `{"schemaVersion":4,`+managedUserWire+`}`, "")
	if response.Code != http.StatusOK || uint64(response.Body.Len()) > catalogueprotocol.CatalogueV1ManagedPageV4ResponseBytesMaximum { // #nosec G115 -- a length.
		t.Fatalf("frame: status %d, %d bytes; want within %d", response.Code, response.Body.Len(), catalogueprotocol.CatalogueV1ManagedPageV4ResponseBytesMaximum)
	}
	if got := bytes.Count(response.Body.Bytes(), []byte("installedVersion")); got != pageSize {
		t.Fatalf("%d installed versions, want %d", got, pageSize)
	}
}

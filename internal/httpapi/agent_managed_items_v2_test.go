package httpapi

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue"
	"github.com/m7kni/brewmdm-control-plane/internal/repotest"
	catalogueprotocol "github.com/m7kni/brewmdm-protocol/go/catalogue"
)

type managedCatalogueV2Vector struct {
	QueryRequest  json.RawMessage `json:"queryRequest"`
	QueryResponse json.RawMessage `json:"queryResponse"`
	Cases         []struct {
		Name      string          `json:"name"`
		Record    string          `json:"record"`
		Value     json.RawMessage `json:"value"`
		Outcome   string          `json:"outcome"`
		RefusedBy string          `json:"refusedBy"`
	} `json:"cases"`
}

// readManagedCatalogueV2Vector reads the protocol's managed-catalogue v2
// vectors. CI clones protocol into .private-dependencies/protocol at the pinned
// revision, which is authoritative; the siblings are a local convenience, as in
// the dependency-edge conformance test.
func readManagedCatalogueV2Vector(t *testing.T) managedCatalogueV2Vector {
	t.Helper()
	return readManagedCatalogueVector(t, "managed-catalogue-v2.json")
}

func readManagedCatalogueVector(t *testing.T, file string) managedCatalogueV2Vector {
	t.Helper()
	root := repotest.Root(t)
	name := filepath.Join("vectors", file)
	candidates := []string{
		filepath.Join(root, ".private-dependencies", "protocol", name),
		filepath.Join(root, "..", "brewmdm-protocol", name),
		filepath.Join(root, "..", "protocol", name),
	}
	for _, candidate := range candidates {
		raw, err := os.ReadFile(candidate) // #nosec G304 -- candidates are fixed repository-relative test paths.
		if err != nil {
			continue
		}
		var vector managedCatalogueV2Vector
		if err := json.Unmarshal(raw, &vector); err != nil || len(vector.Cases) == 0 {
			t.Fatalf("decode %s: %v", candidate, err)
		}
		return vector
	}
	t.Fatalf("read protocol managed-catalogue vector from %v", candidates)
	return managedCatalogueV2Vector{}
}

func genericJSON(t *testing.T, raw []byte) any {
	t.Helper()
	var value any
	if err := json.Unmarshal(raw, &value); err != nil {
		t.Fatalf("decode %s: %v", raw, err)
	}
	return value
}

// offeredFromV2 is the stored form of a v2 wire item: absent presentation is an
// empty string or no icon bytes, and the icon is kept decoded.
func offeredFromV2(t *testing.T, item catalogueprotocol.ManagedCatalogueItemV2) pkgcatalogue.DeviceOfferedItem {
	t.Helper()
	entry := pkgcatalogue.DeviceOfferedItem{Source: pkgcatalogue.SelfServiceSourceSignedPackage, ItemID: item.ItemID, DisplayName: item.DisplayName,
		OfferID: item.OfferID, RevisionID: item.RevisionID, TargetVersion: item.TargetVersion, Approval: string(item.Approval), RequestAvailable: item.RequestAvailable}
	if item.Request != nil {
		requestedAt, err := time.Parse(time.RFC3339Nano, item.Request.RequestedAt)
		if err != nil {
			t.Fatal(err)
		}
		stateAt, err := time.Parse(time.RFC3339Nano, item.Request.StateAt)
		if err != nil {
			t.Fatal(err)
		}
		entry.Request = &pkgcatalogue.SelfServiceRequest{ID: item.Request.ID, Source: string(item.Request.Source), ItemID: item.Request.ItemID,
			OfferID: item.Request.OfferID, RevisionID: item.Request.RevisionID, TargetVersion: item.Request.TargetVersion,
			State: string(item.Request.State), RequestedAt: requestedAt, StateAt: stateAt, Reason: item.Request.Reason}
	}
	if item.Description != nil {
		entry.Description = *item.Description
	}
	if item.Category != nil {
		entry.Category = *item.Category
	}
	if item.IconPNG != nil {
		icon, err := base64.StdEncoding.Strict().DecodeString(*item.IconPNG)
		if err != nil {
			t.Fatalf("icon is not stored bytes: %v", err)
		}
		entry.IconPNG = icon
	}
	return entry
}

// #2901 AC2: a schemaVersion 2 query gets the protocol's v2 page, built from
// the stored presentation, and its category reaches the service unchanged.
func TestManagedCatalogueV2AnswersTheProtocolVectorPage(t *testing.T) {
	t.Parallel()
	vector := readManagedCatalogueV2Vector(t)
	var page catalogueprotocol.ManagedCatalogueQueryResponseV2
	if err := json.Unmarshal(vector.QueryResponse, &page); err != nil || len(page.Items) == 0 {
		t.Fatalf("vector page: %v", err)
	}
	service := &agentManagedItemsFake{page: pkgcatalogue.DeviceSelfService{NextCursor: page.NextCursor}}
	for _, item := range page.Items {
		service.page.Items = append(service.page.Items, offeredFromV2(t, item))
	}
	response, token := sendManagedItems(t, service, agentManagedItemsQueryPath, string(vector.QueryRequest), "")
	if response.Code != http.StatusOK || response.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("v2 query = %d %s", response.Code, response.Body)
	}
	if got, want := genericJSON(t, response.Body.Bytes()), genericJSON(t, vector.QueryResponse); !reflect.DeepEqual(got, want) {
		t.Fatalf("v2 page differs from the protocol vector:\n got %s", response.Body)
	}
	var query catalogueprotocol.ManagedCatalogueQueryRequestV2
	if err := json.Unmarshal(vector.QueryRequest, &query); err != nil || query.Category == nil || query.Search == nil {
		t.Fatalf("vector query: %v", err)
	}
	if !bytes.Equal(service.digest, token) || service.query.SchemaVersion != 2 || service.query.Category != *query.Category || service.query.Search != *query.Search ||
		service.query.LocalUser.UID != query.LocalUser.UID || service.query.Cursor != nil {
		t.Fatalf("service query = %+v", service.query)
	}
}

// Every v2 query case in the protocol vector is accepted or refused as the
// vector says; a refusal is the data-free 400 before the service runs.
func TestManagedCatalogueV2QueryCasesFollowTheProtocolVector(t *testing.T) {
	t.Parallel()
	seen := 0
	for _, c := range readManagedCatalogueV2Vector(t).Cases {
		if c.Record != "queryRequest" {
			continue
		}
		seen++
		service := &agentManagedItemsFake{}
		response, _ := sendManagedItems(t, service, agentManagedItemsQueryPath, string(c.Value), "")
		switch c.Outcome {
		case "accept":
			var query catalogueprotocol.ManagedCatalogueQueryRequestV2
			if err := json.Unmarshal(c.Value, &query); err != nil {
				t.Fatal(err)
			}
			want := ""
			if query.Category != nil {
				want = *query.Category
			}
			if response.Code != http.StatusOK || service.digest == nil || service.query.Category != want ||
				response.Body.String() != `{"schemaVersion":2,"items":[],"nextCursor":null}` {
				t.Errorf("%s: %d %s, category %q", c.Name, response.Code, response.Body, service.query.Category)
			}
		case "refuse":
			if response.Code != http.StatusBadRequest || service.digest != nil {
				t.Errorf("%s (%s): %d, service called %v", c.Name, c.RefusedBy, response.Code, service.digest != nil)
			}
		default:
			t.Fatalf("%s: unknown outcome %q", c.Name, c.Outcome)
		}
	}
	if seen == 0 {
		t.Fatal("the vector has no query cases")
	}
}

// Every v2 item case whose value the server could hold is served as the vector
// says: an accepted item verbatim, a refused one as the data-free page failure.
// The rest are wire encodings storage cannot hold (an empty or null member, a
// non-canonical icon string, an unknown member): the server omits an empty
// member and always encodes the icon canonically, so it never sends them.
func TestManagedCatalogueV2ItemCasesFollowTheProtocolVector(t *testing.T) {
	t.Parallel()
	known := map[string]bool{"itemId": true, "displayName": true, "offerId": true, "revisionId": true, "targetVersion": true,
		"approval": true, "requestAvailable": true, "request": true, "description": true, "category": true, "iconPng": true}
	served, refused := 0, 0
	for _, c := range readManagedCatalogueV2Vector(t).Cases {
		if c.Record != "item" {
			continue
		}
		var members map[string]json.RawMessage
		if err := json.Unmarshal(c.Value, &members); err != nil {
			t.Fatal(err)
		}
		storable := true
		for name, raw := range members {
			text, isString := "", json.Unmarshal(raw, new(string)) == nil
			if isString {
				_ = json.Unmarshal(raw, &text)
			}
			switch {
			case !known[name]:
				storable = false
			case name == "description" || name == "category":
				storable = storable && isString && text != ""
			case name == "iconPng":
				decoded, err := base64.StdEncoding.Strict().DecodeString(text)
				storable = storable && isString && err == nil && len(decoded) > 0 && base64.StdEncoding.EncodeToString(decoded) == text
			}
		}
		if !storable {
			if c.Outcome != "refuse" || c.RefusedBy != "schema" {
				t.Errorf("%s: a value storage cannot hold is %s by %q", c.Name, c.Outcome, c.RefusedBy)
			}
			continue
		}
		var item catalogueprotocol.ManagedCatalogueItemV2
		if err := json.Unmarshal(c.Value, &item); err != nil {
			t.Fatal(err)
		}
		service := &agentManagedItemsFake{page: pkgcatalogue.DeviceSelfService{Items: []pkgcatalogue.DeviceOfferedItem{offeredFromV2(t, item)}}}
		response, _ := sendManagedItems(t, service, agentManagedItemsQueryPath, `{"schemaVersion":2,`+managedUserWire+`}`, "")
		switch c.Outcome {
		case "accept":
			served++
			var page struct {
				Items []json.RawMessage `json:"items"`
			}
			if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &page) != nil || len(page.Items) != 1 ||
				!reflect.DeepEqual(genericJSON(t, page.Items[0]), genericJSON(t, c.Value)) {
				t.Errorf("%s: %d %s", c.Name, response.Code, response.Body)
			}
		case "refuse":
			refused++
			if response.Code != http.StatusServiceUnavailable || strings.Contains(response.Body.String(), item.ItemID) {
				t.Errorf("%s (%s): %d %s", c.Name, c.RefusedBy, response.Code, response.Body)
			}
		default:
			t.Fatalf("%s: unknown outcome %q", c.Name, c.Outcome)
		}
	}
	if served == 0 || refused == 0 {
		t.Fatalf("served %d and refused %d storable item cases; the vector must exercise both", served, refused)
	}
}

// A server never mixes versions: a v1 query gets a v1 page without
// presentation and cannot filter by category; only 1 to 4 are versions.
func TestManagedCatalogueQueryVersionsNeverMix(t *testing.T) {
	t.Parallel()
	item, offer, revision := uuid.New(), uuid.New(), uuid.New()
	page := pkgcatalogue.DeviceSelfService{Items: []pkgcatalogue.DeviceOfferedItem{{
		ItemID: item.String(), OfferID: offer.String(), RevisionID: revision.String(), Source: pkgcatalogue.SelfServiceSourceSignedPackage,
		DisplayName: "Fixture", TargetVersion: "1.2.3", Approval: pkgcatalogue.ApprovalRequired, RequestAvailable: true,
		Description: "Draws diagrams.", Category: "Design",
	}}}
	service := &agentManagedItemsFake{page: page}
	response, _ := sendManagedItems(t, service, agentManagedItemsQueryPath, `{"schemaVersion":1,`+managedUserWire+`}`, "")
	var v1 catalogueprotocol.ManagedCatalogueQueryResponseV1
	decoder := json.NewDecoder(bytes.NewReader(response.Body.Bytes()))
	decoder.DisallowUnknownFields()
	if response.Code != http.StatusOK || decoder.Decode(&v1) != nil || v1.SchemaVersion != 1 || len(v1.Items) != 1 || service.query.Category != "" || service.query.SchemaVersion != 1 {
		t.Fatalf("v1 page = %d %s", response.Code, response.Body)
	}
	service = &agentManagedItemsFake{page: page}
	response, _ = sendManagedItems(t, service, agentManagedItemsQueryPath, `{"schemaVersion":2,`+managedUserWire+`}`, "")
	var v2 catalogueprotocol.ManagedCatalogueQueryResponseV2
	decoder = json.NewDecoder(bytes.NewReader(response.Body.Bytes()))
	decoder.DisallowUnknownFields()
	if response.Code != http.StatusOK || decoder.Decode(&v2) != nil || v2.SchemaVersion != 2 || len(v2.Items) != 1 || service.query.SchemaVersion != 2 ||
		v2.Items[0].Description == nil || *v2.Items[0].Description != "Draws diagrams." || v2.Items[0].Category == nil || *v2.Items[0].Category != "Design" || v2.Items[0].IconPNG != nil {
		t.Fatalf("v2 page = %d %s", response.Code, response.Body)
	}
	for name, body := range map[string]string{
		"a v1 category":     `{"schemaVersion":1,` + managedUserWire + `,"category":"Design"}`,
		"version 0":         `{"schemaVersion":0,` + managedUserWire + `}`,
		"version 5":         `{"schemaVersion":5,` + managedUserWire + `}`,
		"a version string":  `{"schemaVersion":"2",` + managedUserWire + `}`,
		"a fractional":      `{"schemaVersion":2.5,` + managedUserWire + `}`,
		"duplicate version": `{"schemaVersion":1,"schemaVersion":2,` + managedUserWire + `}`,
	} {
		service := &agentManagedItemsFake{page: page}
		if response, _ := sendManagedItems(t, service, agentManagedItemsQueryPath, body, ""); response.Code != http.StatusBadRequest || service.digest != nil {
			t.Errorf("%s = %d, service called %v", name, response.Code, service.digest != nil)
		}
	}
}

// The protocol says the stored presentation bounds equal its wire bounds, so
// every value the console accepts can be served.
func TestCataloguePresentationLimitsFitTheManagedCatalogueWire(t *testing.T) {
	t.Parallel()
	stored := adminapi.CataloguePresentationLimitsV1()
	for name, pair := range map[string][2]uint64{
		"description bytes": {uint64(stored.DescriptionUTF8Bytes), catalogueprotocol.CatalogueV1ManagedDescriptionUTF8BytesMaximum}, // #nosec G115 -- positive embedded limits.
		"category bytes":    {uint64(stored.CategoryUTF8Bytes), catalogueprotocol.CatalogueV1ManagedCategoryUTF8BytesMaximum},       // #nosec G115 -- positive embedded limits.
		"icon bytes":        {uint64(stored.IconPNGBytes), catalogueprotocol.CatalogueV1ManagedIconPngBytesMaximum},                 // #nosec G115 -- positive embedded limits.
		"icon pixels":       {uint64(stored.IconDimensionPixels), catalogueprotocol.CatalogueV1ManagedIconDimensionPixelsMaximum},   // #nosec G115 -- positive embedded limits.
	} {
		if pair[0] == 0 || pair[0] > pair[1] {
			t.Errorf("stored %s %d exceeds the wire bound %d", name, pair[0], pair[1])
		}
	}
}

// A full v2 page with every member at its bound and Go's six-byte escapes is
// over the v1 frame bound and within the v2 one; one more item is refused.
func TestManagedCatalogueV2MaximumEncodedFrame(t *testing.T) {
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
	text := strings.Repeat("<", int(catalogueprotocol.CatalogueV1ManagedTextUTF8BytesMaximum))
	reason := strings.Repeat("<", int(catalogueprotocol.CatalogueV1RejectionReasonUTF8BytesMaximum))
	description := strings.Repeat("<", int(catalogueprotocol.CatalogueV1ManagedDescriptionUTF8BytesMaximum))
	category := strings.Repeat("<", int(catalogueprotocol.CatalogueV1ManagedCategoryUTF8BytesMaximum))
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
			Description: description, Category: category, IconPNG: icon,
		})
	}
	body := `{"schemaVersion":2,` + managedUserWire + `,"category":"` + strings.Repeat("é", int(catalogueprotocol.CatalogueV1ManagedCategoryUTF8BytesMaximum)/2) + `"}`
	response, _ := sendManagedItems(t, service, agentManagedItemsQueryPath, body, "")
	if response.Code != http.StatusOK || response.Body.Len() > int(catalogueprotocol.CatalogueV1ManagedPageV2ResponseBytesMaximum) ||
		response.Body.Len() <= int(catalogueprotocol.CatalogueV1ManagedPageResponseBytesMaximum) {
		t.Fatalf("frame: status %d, %d bytes; want over %d and within %d", response.Code, response.Body.Len(),
			catalogueprotocol.CatalogueV1ManagedPageResponseBytesMaximum, catalogueprotocol.CatalogueV1ManagedPageV2ResponseBytesMaximum)
	}
	var page catalogueprotocol.ManagedCatalogueQueryResponseV2
	decoder := json.NewDecoder(response.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&page); err != nil || page.SchemaVersion != 2 || len(page.Items) != pageSize || page.NextCursor == nil || *page.NextCursor != cursor {
		t.Fatalf("typed frame: %d items, error %v", len(page.Items), err)
	}
	for i, item := range page.Items {
		if item.ItemID != service.page.Items[i].ItemID || item.Description == nil || *item.Description != description || item.Category == nil || *item.Category != category ||
			item.IconPNG == nil || *item.IconPNG != base64.StdEncoding.EncodeToString(icon) {
			t.Fatalf("frame item %d lost its presentation", i)
		}
	}
	service.page.Items = append(service.page.Items, service.page.Items[0])
	if response, _ = sendManagedItems(t, service, agentManagedItemsQueryPath, body, ""); response.Code != http.StatusServiceUnavailable || strings.Contains(response.Body.String(), service.page.Items[0].ItemID) {
		t.Errorf("oversized v2 page escaped: status %d", response.Code)
	}
}

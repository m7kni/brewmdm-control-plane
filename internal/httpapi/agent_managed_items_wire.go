package httpapi

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strings"
	"unicode/utf8"

	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/appsbooks"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue"
	"github.com/m7kni/brewmdm-control-plane/internal/raster"
	catalogueprotocol "github.com/m7kni/brewmdm-protocol/go/catalogue"
)

func validManagedCursorText(cursor string) bool {
	if uint64(len(cursor)) != catalogueprotocol.CatalogueV1ManagedCursorUTF8Bytes {
		return false
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(cursor)
	return err == nil && base64.RawURLEncoding.EncodeToString(raw) == cursor
}

func managedText(value string) bool {
	return value != "" && uint64(len(value)) <= catalogueprotocol.CatalogueV1ManagedTextUTF8BytesMaximum && utf8.ValidString(value)
}

func managedReason(value string) bool {
	return value != "" && uint64(len(value)) <= catalogueprotocol.CatalogueV1RejectionReasonUTF8BytesMaximum && utf8.ValidString(value) &&
		strings.TrimSpace(value) == value && !strings.ContainsFunc(value, func(r rune) bool { return r < ' ' || r == '\x7f' })
}

func managedRequestSummary(request pkgcatalogue.SelfServiceRequest) (catalogueprotocol.ManagedCatalogueRequestSummaryV1, bool) {
	var invalid catalogueprotocol.ManagedCatalogueRequestSummaryV1
	state := catalogueprotocol.ManagedCatalogueStateV1(request.State)
	switch state {
	case catalogueprotocol.ManagedCatalogueStateV1AwaitingApproval, catalogueprotocol.ManagedCatalogueStateV1AwaitingInventory,
		catalogueprotocol.ManagedCatalogueStateV1Queued, catalogueprotocol.ManagedCatalogueStateV1AwaitingConfirmation,
		catalogueprotocol.ManagedCatalogueStateV1Confirmed, catalogueprotocol.ManagedCatalogueStateV1Failed, catalogueprotocol.ManagedCatalogueStateV1Rejected:
	default:
		return invalid, false
	}
	if request.Source != string(catalogueprotocol.ManagedCatalogueSourceV1SignedPackage) || !canonicalid.Valid(request.ID) || !canonicalid.Valid(request.ItemID) ||
		!canonicalid.Valid(request.OfferID) || !canonicalid.Valid(request.RevisionID) || !managedText(request.TargetVersion) ||
		(state == catalogueprotocol.ManagedCatalogueStateV1Rejected && request.Reason == nil) || (request.Reason != nil && !managedReason(*request.Reason)) {
		return invalid, false
	}
	requestedAt, requestedErr := request.RequestedAt.UTC().MarshalText()
	stateAt, stateErr := request.StateAt.UTC().MarshalText()
	if requestedErr != nil || stateErr != nil || request.RequestedAt.IsZero() || request.StateAt.IsZero() {
		return invalid, false
	}
	return catalogueprotocol.ManagedCatalogueRequestSummaryV1{
		ID: request.ID, Source: catalogueprotocol.ManagedCatalogueSourceV1SignedPackage,
		ItemID: request.ItemID, OfferID: request.OfferID, RevisionID: request.RevisionID, TargetVersion: request.TargetVersion,
		RequestedAt: string(requestedAt), State: state, StateAt: string(stateAt), Reason: request.Reason,
	}, true
}

func managedCatalogueItem(entry pkgcatalogue.DeviceOfferedItem) (catalogueprotocol.ManagedCatalogueItemV1, bool) {
	var invalid catalogueprotocol.ManagedCatalogueItemV1
	approval := catalogueprotocol.ManagedCatalogueApprovalV1(entry.Approval)
	if entry.Source != string(catalogueprotocol.ManagedCatalogueSourceV1SignedPackage) || !canonicalid.Valid(entry.ItemID) ||
		!canonicalid.Valid(entry.OfferID) || !canonicalid.Valid(entry.RevisionID) || !managedText(entry.DisplayName) || !managedText(entry.TargetVersion) ||
		(approval != catalogueprotocol.ManagedCatalogueApprovalV1Required && approval != catalogueprotocol.ManagedCatalogueApprovalV1NotRequired) {
		return invalid, false
	}
	item := catalogueprotocol.ManagedCatalogueItemV1{
		ItemID: entry.ItemID, DisplayName: entry.DisplayName, OfferID: entry.OfferID, RevisionID: entry.RevisionID,
		TargetVersion: entry.TargetVersion, Approval: approval, RequestAvailable: entry.RequestAvailable,
	}
	if entry.Request != nil {
		request, ok := managedRequestSummary(*entry.Request)
		if !ok || request.ItemID != entry.ItemID {
			return invalid, false
		}
		item.Request = &request
	}
	return item, true
}

// managedCatalogueItemV2 adds the stored presentation to the v1 item. Each
// member is present only when the operator set it, and is checked against the
// v2 rules and catalogue limits before it is sent.
func managedCatalogueItemV2(entry pkgcatalogue.DeviceOfferedItem) (catalogueprotocol.ManagedCatalogueItemV2, bool) {
	var invalid catalogueprotocol.ManagedCatalogueItemV2
	base, ok := managedCatalogueItem(entry)
	if !ok {
		return invalid, false
	}
	item := catalogueprotocol.ManagedCatalogueItemV2{
		ItemID: base.ItemID, DisplayName: base.DisplayName, OfferID: base.OfferID, RevisionID: base.RevisionID,
		TargetVersion: base.TargetVersion, Approval: base.Approval, RequestAvailable: base.RequestAvailable, Request: base.Request,
	}
	if entry.Description != "" {
		if !pkgcatalogue.ValidPresentationText(entry.Description, int(catalogueprotocol.CatalogueV1ManagedDescriptionUTF8BytesMaximum), true) {
			return invalid, false
		}
		item.Description = &entry.Description
	}
	if entry.Category != "" {
		if !pkgcatalogue.ValidPresentationText(entry.Category, int(catalogueprotocol.CatalogueV1ManagedCategoryUTF8BytesMaximum), false) {
			return invalid, false
		}
		item.Category = &entry.Category
	}
	if len(entry.IconPNG) != 0 {
		// Bounds the decoded bytes and both header dimensions, and requires PNG.
		if raster.BoundedFormat(entry.IconPNG, catalogueprotocol.CatalogueV1ManagedIconPngBytesMaximum, catalogueprotocol.CatalogueV1ManagedIconDimensionPixelsMaximum) != "png" {
			return invalid, false
		}
		icon := base64.StdEncoding.EncodeToString(entry.IconPNG)
		item.IconPNG = &icon
	}
	return item, true
}

func managedStoreRequestSummary(request appsbooks.StoreRequest) (catalogueprotocol.ManagedCatalogueStoreRequestSummaryV3, bool) {
	var invalid catalogueprotocol.ManagedCatalogueStoreRequestSummaryV3
	state := catalogueprotocol.ManagedCatalogueStoreStateV3(request.State)
	switch state {
	case catalogueprotocol.ManagedCatalogueStoreStateV3OnHold, catalogueprotocol.ManagedCatalogueStoreStateV3Failed:
		if request.Reason == nil {
			return invalid, false
		}
	case catalogueprotocol.ManagedCatalogueStoreStateV3AwaitingLicence, catalogueprotocol.ManagedCatalogueStoreStateV3Queued,
		catalogueprotocol.ManagedCatalogueStoreStateV3AwaitingConfirmation, catalogueprotocol.ManagedCatalogueStoreStateV3Confirmed:
	default:
		return invalid, false
	}
	requestedAt, requestedErr := request.RequestedAt.UTC().MarshalText()
	stateAt, stateErr := request.StateAt.UTC().MarshalText()
	if !canonicalid.Valid(request.ID.String()) || !canonicalid.Valid(request.ItemID.String()) || !canonicalid.Valid(request.OfferID.String()) || !managedAppStoreID(request.AppStoreID) ||
		(request.Reason != nil && !managedReason(*request.Reason)) || requestedErr != nil || stateErr != nil || request.RequestedAt.IsZero() || request.StateAt.IsZero() {
		return invalid, false
	}
	return catalogueprotocol.ManagedCatalogueStoreRequestSummaryV3{
		ID: request.ID.String(), Source: catalogueprotocol.ManagedCatalogueStoreSourceV3LicensedStore, ItemID: request.ItemID.String(),
		OfferID: request.OfferID.String(), AppStoreID: request.AppStoreID, RequestedAt: string(requestedAt), State: state, StateAt: string(stateAt), Reason: request.Reason,
	}, true
}

func managedAppStoreID(value string) bool {
	return value != "" && uint64(len(value)) <= catalogueprotocol.CatalogueV1ManagedAppStoreIDUTF8BytesMaximum && value[0] != '0' && strings.Trim(value, "0123456789") == ""
}

// managedCatalogueStoreItem projects one licensed App Store item. Apple's name
// has no published bound, so a name the wire cannot carry gives way to the
// App Store identifier instead of failing the whole page.
func managedCatalogueStoreItem(entry appsbooks.StoreOffer) (catalogueprotocol.ManagedCatalogueStoreItemV3, bool) {
	var invalid catalogueprotocol.ManagedCatalogueStoreItemV3
	name := entry.DisplayName
	if !managedText(name) {
		name = entry.Asset.AdamID
	}
	if !canonicalid.Valid(entry.ItemID.String()) || !canonicalid.Valid(entry.OfferID.String()) || !managedAppStoreID(entry.Asset.AdamID) {
		return invalid, false
	}
	item := catalogueprotocol.ManagedCatalogueStoreItemV3{ItemID: entry.ItemID.String(), DisplayName: name, OfferID: entry.OfferID.String(),
		AppStoreID: entry.Asset.AdamID, RequestAvailable: entry.RequestAvailable}
	if entry.Request != nil {
		request, ok := managedStoreRequestSummary(*entry.Request)
		if !ok || request.ItemID != item.ItemID {
			return invalid, false
		}
		item.Request = &request
	}
	return item, true
}

// managedInstallState checks a version 4 install state against its contract. A
// version the wire cannot carry is left out, and the state still stands.
func managedInstallState(value, version string, requestAvailable bool) (state catalogueprotocol.ManagedCatalogueInstallStateV4, installed *string, ok bool) {
	state = catalogueprotocol.ManagedCatalogueInstallStateV4(value)
	switch state {
	case catalogueprotocol.ManagedCatalogueInstallStateV4NotInstalled, catalogueprotocol.ManagedCatalogueInstallStateV4Unknown:
		return state, nil, version == ""
	case catalogueprotocol.ManagedCatalogueInstallStateV4UpToDate, catalogueprotocol.ManagedCatalogueInstallStateV4Installed:
		if requestAvailable {
			return state, nil, false
		}
	case catalogueprotocol.ManagedCatalogueInstallStateV4UpdateAvailable:
	default:
		return state, nil, false
	}
	if managedText(version) {
		installed = &version
	}
	return state, installed, true
}

func managedCatalogueItemV4(entry pkgcatalogue.DeviceOfferedItem) (catalogueprotocol.ManagedCatalogueItemV4, bool) {
	base, ok := managedCatalogueItemV2(entry)
	state, version, stateOK := managedInstallState(entry.InstallState, entry.InstalledVersion, entry.RequestAvailable)
	if !ok || !stateOK {
		return catalogueprotocol.ManagedCatalogueItemV4{}, false
	}
	return catalogueprotocol.ManagedCatalogueItemV4{
		ItemID: base.ItemID, DisplayName: base.DisplayName, OfferID: base.OfferID, RevisionID: base.RevisionID, TargetVersion: base.TargetVersion,
		Approval: base.Approval, InstallState: state, InstalledVersion: version, RequestAvailable: base.RequestAvailable, Request: base.Request,
		Description: base.Description, Category: base.Category, IconPNG: base.IconPNG,
	}, true
}

func managedCatalogueStoreItemV4(entry appsbooks.StoreOffer) (catalogueprotocol.ManagedCatalogueStoreItemV4, bool) {
	base, ok := managedCatalogueStoreItem(entry)
	state, version, stateOK := managedInstallState(entry.InstallState, entry.InstalledVersion, entry.RequestAvailable)
	if !ok || !stateOK {
		return catalogueprotocol.ManagedCatalogueStoreItemV4{}, false
	}
	return catalogueprotocol.ManagedCatalogueStoreItemV4{
		ItemID: base.ItemID, DisplayName: base.DisplayName, OfferID: base.OfferID, AppStoreID: base.AppStoreID,
		InstallState: state, InstalledVersion: version, RequestAvailable: base.RequestAvailable, Request: base.Request,
	}, true
}

// managedCataloguePage projects the page into the queried version's wire
// record. A version 1 page never carries a version 2 member.
func managedCataloguePage(version uint64, page pkgcatalogue.DeviceSelfService) (any, uint64, bool) {
	switch version {
	case catalogueprotocol.CatalogueV1FormatVersion:
		response := catalogueprotocol.ManagedCatalogueQueryResponseV1{SchemaVersion: version,
			Items: make([]catalogueprotocol.ManagedCatalogueItemV1, 0, len(page.Items)), NextCursor: page.NextCursor}
		for _, entry := range page.Items {
			item, ok := managedCatalogueItem(entry)
			if !ok {
				return nil, 0, false
			}
			response.Items = append(response.Items, item)
		}
		return response, catalogueprotocol.CatalogueV1ManagedPageResponseBytesMaximum, true
	case managedCatalogueQueryV2:
		response := catalogueprotocol.ManagedCatalogueQueryResponseV2{SchemaVersion: version,
			Items: make([]catalogueprotocol.ManagedCatalogueItemV2, 0, len(page.Items)), NextCursor: page.NextCursor}
		for _, entry := range page.Items {
			item, ok := managedCatalogueItemV2(entry)
			if !ok {
				return nil, 0, false
			}
			response.Items = append(response.Items, item)
		}
		return response, catalogueprotocol.CatalogueV1ManagedPageV2ResponseBytesMaximum, true
	case managedCatalogueQueryV3:
		response := catalogueprotocol.ManagedCatalogueQueryResponseV3{SchemaVersion: version,
			Items:      make([]catalogueprotocol.ManagedCatalogueItemV2, 0, len(page.Items)),
			StoreItems: make([]catalogueprotocol.ManagedCatalogueStoreItemV3, 0, len(page.StoreItems)), NextCursor: page.NextCursor}
		for _, entry := range page.Items {
			item, ok := managedCatalogueItemV2(entry)
			if !ok {
				return nil, 0, false
			}
			response.Items = append(response.Items, item)
		}
		for _, entry := range page.StoreItems {
			item, ok := managedCatalogueStoreItem(entry)
			if !ok {
				return nil, 0, false
			}
			response.StoreItems = append(response.StoreItems, item)
		}
		return response, catalogueprotocol.CatalogueV1ManagedPageV3ResponseBytesMaximum, true
	case managedCatalogueQueryV4:
		response := catalogueprotocol.ManagedCatalogueQueryResponseV4{SchemaVersion: version,
			Items:      make([]catalogueprotocol.ManagedCatalogueItemV4, 0, len(page.Items)),
			StoreItems: make([]catalogueprotocol.ManagedCatalogueStoreItemV4, 0, len(page.StoreItems)), NextCursor: page.NextCursor}
		for _, entry := range page.Items {
			item, ok := managedCatalogueItemV4(entry)
			if !ok {
				return nil, 0, false
			}
			response.Items = append(response.Items, item)
		}
		for _, entry := range page.StoreItems {
			item, ok := managedCatalogueStoreItemV4(entry)
			if !ok {
				return nil, 0, false
			}
			response.StoreItems = append(response.StoreItems, item)
		}
		return response, catalogueprotocol.CatalogueV1ManagedPageV4ResponseBytesMaximum, true
	default:
		return nil, 0, false
	}
}

func writeManagedCataloguePage(writer http.ResponseWriter, version uint64, page pkgcatalogue.DeviceSelfService) {
	if uint64(len(page.Items)+len(page.StoreItems)) > catalogueprotocol.CatalogueV1ManagedPageSizeMaximum || (page.NextCursor != nil && !validManagedCursorText(*page.NextCursor)) {
		writeAgentManagedItemsFailure(writer, pkgcatalogue.ErrObjectUnavailable)
		return
	}
	response, bound, ok := managedCataloguePage(version, page)
	if !ok {
		writeAgentManagedItemsFailure(writer, pkgcatalogue.ErrObjectUnavailable)
		return
	}
	// Measure the actual escaped wire bytes before sending the status or any
	// data. A protocol text bound alone is not an encoded frame bound.
	raw, err := json.Marshal(response)
	if err != nil || uint64(len(raw)) > bound {
		writeAgentManagedItemsFailure(writer, pkgcatalogue.ErrObjectUnavailable)
		return
	}
	writer.Header().Set("Cache-Control", "no-store")
	writer.Header().Set("Content-Type", "application/json")
	ensureRequestID(writer)
	writer.WriteHeader(http.StatusOK)
	_, _ = writer.Write(raw)
}

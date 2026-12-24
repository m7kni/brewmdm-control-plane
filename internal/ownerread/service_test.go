package ownerread

import (
	"strings"
	"testing"
	"time"

	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	catalogueprotocol "github.com/m7kni/brewmdm-protocol/go/catalogue"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

func TestCurrentInventoryCursorFitsIngressWithProtocolMaximumCurrentVersion(t *testing.T) {
	limits, err := adminapi.LimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	currentVersion := protocolMaximumCurrentVersion(t)
	result := InventoryPage{
		DeviceID: "11111111-1111-4111-8111-111111111111", CollectedAt: time.Date(2026, time.August, 8, 1, 2, 3, 0, time.UTC), AcceptedAt: time.Date(2026, time.August, 8, 1, 2, 4, 0, time.UTC),
		CatalogueMetadata: []protocol.HomebrewInventoryCatalogueMetadataEntryV2{},
		Items:             []InventoryItem{{Kind: "formula", Tap: stringPointer("homebrew/core"), Token: "example", InstalledVersions: []string{"1"}, CurrentVersion: &currentVersion, Outdated: true}},
	}
	query := DepthQuery{Sort: "currentVersion", Direction: "asc", Filters: map[string]string{}}
	page, err := pageCurrentInventory(result, deviceDepthResource(result.DeviceID), query, depthListCursor{}, "22222222-2222-4222-8222-222222222222", true, false, limits.ResponseBytes)
	if err != nil || page.NextCursor == nil {
		t.Fatalf("pageCurrentInventory() = %#v, %v", page, err)
	}
	if uint64(len(*page.NextCursor)) > limits.CursorUTF8Bytes {
		t.Fatalf("currentVersion cursor bytes = %d, limit = %d", len(*page.NextCursor), limits.CursorUTF8Bytes)
	}
}

func stringPointer(value string) *string { return &value }

func protocolMaximumCurrentVersion(t *testing.T) string {
	t.Helper()
	currentVersion := strings.Repeat("v", int(catalogueprotocol.CatalogueV1DescriptionUTF8BytesMaximum))
	tap := "homebrew/core"
	identity := protocol.HomebrewInventoryIdentityV1{Kind: protocol.HomebrewInventoryPackageKindV1Formula, Tap: &tap, Token: "example"}
	content := protocol.HomebrewInventoryContentV2{
		HashRevision: "brewmdm.homebrew-inventory-content/v2.2",
		Installed: protocol.HomebrewInventoryContentV1{
			HashRevision: "brewmdm.homebrew-inventory-content/v1.2", SourceFormat: "homebrew-info-json-v2",
			Formulae: []protocol.HomebrewInventoryFormulaV1{{Identity: identity, Installed: []protocol.HomebrewInventoryInstalledVersionV1{{Version: "1"}}, Outdated: true, LicenseTruncated: false}}, Casks: []protocol.HomebrewInventoryCaskV1{},
		},
		Outdated: protocol.HomebrewInventoryOutdatedProjectionV2{
			SourceFormat: "homebrew-outdated-json-v2", Formulae: []protocol.HomebrewInventoryOutdatedRecordV2{{Identity: identity, InstalledVersions: []string{"1"}, CurrentVersion: currentVersion}}, Casks: []protocol.HomebrewInventoryOutdatedRecordV2{},
		},
		CatalogueMetadata: []protocol.HomebrewInventoryCatalogueMetadataEntryV2{},
	}
	if err := protocol.ValidateHomebrewInventoryContentV2(content); err != nil {
		t.Fatalf("maximum currentVersion fixture is not protocol-valid: %v", err)
	}
	content.Outdated.Formulae[0].CurrentVersion += "v"
	if err := protocol.ValidateHomebrewInventoryContentV2(content); err == nil {
		t.Fatal("currentVersion fixture does not exercise the protocol maximum")
	}
	return currentVersion
}

func TestInventoryDiffPagingHonorsResponseBytesBeforeItemCount(t *testing.T) {
	firstCursorID := "44444444-4444-4444-8444-444444444444"
	changes := []InventoryPackageChange{
		{Kind: "formula", Identity: "homebrew/core/alpha", ChangeKind: "changed", BeforeInstalledVersions: []string{strings.Repeat("a", 128)}, AfterInstalledVersions: []string{strings.Repeat("b", 128)}, BeforeInstalledVersionCount: 1, AfterInstalledVersionCount: 1, VersionsComplete: true, cursorObservationID: firstCursorID, cursorOrdinal: 1},
		{Kind: "formula", Identity: "homebrew/core/beta", ChangeKind: "changed", BeforeInstalledVersions: []string{strings.Repeat("c", 128)}, AfterInstalledVersions: []string{strings.Repeat("d", 128)}, BeforeInstalledVersionCount: 1, AfterInstalledVersionCount: 1, VersionsComplete: true, cursorObservationID: firstCursorID, cursorOrdinal: 2},
	}
	result := InventoryHistoryDiff{DeviceID: "11111111-1111-4111-8111-111111111111", FromObservationID: "22222222-2222-4222-8222-222222222222", ToObservationID: "33333333-3333-4333-8333-333333333333", ChangesComplete: true, Changes: changes}
	cursor := encodeDiffCursor(diffCursor{ObservationID: firstCursorID, Ordinal: 1})
	one := result
	one.Changes, one.NextCursor = changes[:1], &cursor
	responseBytes := encodedResponseSize(t, one)

	page, nextCursor, err := pageInventoryPackageChanges(result, 2, responseBytes)
	if err != nil || len(page) != 1 || nextCursor == nil || *nextCursor != cursor {
		t.Fatalf("pageInventoryPackageChanges() = %#v, %v, %v", page, nextCursor, err)
	}
	single := InventoryHistoryDiff{DeviceID: result.DeviceID, FromObservationID: result.FromObservationID, ToObservationID: result.ToObservationID, ChangesComplete: true, Changes: changes[:1]}
	summarized, nextCursor, err := pageInventoryPackageChanges(single, 2, encodedResponseSize(t, single)-1)
	if err != nil || nextCursor != nil || len(summarized) != 1 || summarized[0].VersionsComplete || summarized[0].BeforeInstalledVersionCount != 1 || len(summarized[0].BeforeInstalledVersions) != 0 {
		t.Fatalf("oversize single change summary = %#v, %v, %v", summarized, nextCursor, err)
	}
}

func TestDiffCursorIsCompactAndCanonicalForLongInventoryIdentities(t *testing.T) {
	cursor := encodeDiffCursor(diffCursor{ObservationID: "44444444-4444-4444-8444-444444444444", Ordinal: 20_000})
	if len(cursor) >= 4096 {
		t.Fatalf("diff cursor bytes = %d", len(cursor))
	}
	decoded, err := parseDiffCursor(cursor)
	if err != nil || decoded.observationID == nil || decoded.observationID.String() != "44444444-4444-4444-8444-444444444444" || decoded.ordinal == nil || *decoded.ordinal != 20_000 {
		t.Fatalf("parseDiffCursor() = %#v, %v", decoded, err)
	}
	longIdentity := strings.Repeat("tap/", 2_048) + strings.Repeat("token", 2_048)
	change := InventoryPackageChange{Kind: "formula", Identity: longIdentity, ChangeKind: "added", AfterInstalledVersions: []string{"1"}, AfterInstalledVersionCount: 1, VersionsComplete: true, cursorObservationID: decoded.observationID.String(), cursorOrdinal: *decoded.ordinal}
	result := InventoryHistoryDiff{DeviceID: "11111111-1111-4111-8111-111111111111", FromObservationID: "22222222-2222-4222-8222-222222222222", ToObservationID: "33333333-3333-4333-8333-333333333333", ChangesComplete: true, Changes: []InventoryPackageChange{change, change}}
	_, emitted, err := pageInventoryPackageChanges(result, 1, 1<<20)
	if err != nil || emitted == nil || *emitted != cursor || len(*emitted) >= 4096 {
		t.Fatalf("long-identity page cursor = %v, %v", emitted, err)
	}
}

func TestPackageHistoryPagingHonorsResponseBytesBeforeItemCount(t *testing.T) {
	at := time.Date(2026, time.August, 8, 1, 2, 3, 0, time.UTC)
	items := []PackageHistoryEvent{
		{DeviceID: "11111111-1111-4111-8111-111111111111", DeviceName: "Alpha Mac", ObservationID: "22222222-2222-4222-8222-222222222222", ChangeKind: "changed", OccurredAt: at, BeforeInstalledVersions: []string{strings.Repeat("a", 128)}, AfterInstalledVersions: []string{strings.Repeat("b", 128)}, BeforeInstalledVersionCount: 1, AfterInstalledVersionCount: 1, VersionsComplete: true},
		{DeviceID: "33333333-3333-4333-8333-333333333333", DeviceName: "Beta Mac", ObservationID: "44444444-4444-4444-8444-444444444444", ChangeKind: "changed", OccurredAt: at.Add(-time.Second), BeforeInstalledVersions: []string{strings.Repeat("c", 128)}, AfterInstalledVersions: []string{strings.Repeat("d", 128)}, BeforeInstalledVersionCount: 1, AfterInstalledVersionCount: 1, VersionsComplete: true},
	}
	result := PackageHistoryEventPage{Kind: "formula", Identity: "homebrew/core/example", Items: items}
	cursor := encodePackageHistoryCursor(packageHistoryCursor{OccurredAt: items[0].OccurredAt.Format(time.RFC3339Nano), ObservationID: items[0].ObservationID, DeviceID: items[0].DeviceID})
	one := result
	one.Items, one.NextCursor = items[:1], &cursor
	responseBytes := encodedResponseSize(t, one)

	page, nextCursor, err := pagePackageHistory(result, 2, responseBytes)
	if err != nil || len(page) != 1 || nextCursor == nil || *nextCursor != cursor {
		t.Fatalf("pagePackageHistory() = %#v, %v, %v", page, nextCursor, err)
	}
}

func encodedResponseSize(t *testing.T, value any) uint64 {
	t.Helper()
	for size := uint64(1); ; size++ {
		fits, err := fitsJSONResponse(value, size)
		if err != nil {
			t.Fatal(err)
		}
		if fits {
			return size
		}
	}
}

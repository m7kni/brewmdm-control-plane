package statusfacts

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

const backgroundTaskRegistration = `[{"identifier":"A","uid":501,"path":"/Library/a.plist","state":"enabled","type":"daemon","launchd":{"label":"a","program":"/bin/a","checksum":"hash","device-management":{"configuration-identifier":"C","asset-identifier":"A","asset-server-token":"SECRET-TOKEN"}}}]`

func backgroundItem(t *testing.T, document DeviceFacts) Item {
	t.Helper()
	for _, item := range document.Items {
		if item.StatusItem == "services.background-task" {
			return item
		}
	}
	t.Fatal("no services.background-task item")
	return Item{}
}

// A declaration server token is an unsalted hash of the payload text. The device
// reports the asset's token inside a background-task registration; it must be
// reported (a missing one is malformed) but never retained.
func TestBackgroundTaskIngestDoesNotRetainTheAssetServerToken(t *testing.T) {
	at := time.Date(2026, 10, 8, 12, 0, 0, 0, time.UTC)
	document, err := Apply(Unreported(), []ItemValue{{Name: "services.background-task", Value: json.RawMessage(backgroundTaskRegistration)}}, true, uuid.New(), at, everyTypedItem())
	if err != nil {
		t.Fatal(err)
	}
	item := backgroundItem(t, document)
	if item.State != "reported" || !strings.Contains(string(item.Value), `"asset-identifier":"A"`) {
		t.Fatalf("registration lost: %+v", item)
	}
	if strings.Contains(string(item.Value), "SECRET-TOKEN") || strings.Contains(string(item.Value), "asset-server-token") {
		t.Fatalf("projection retained the server token: %s", item.Value)
	}
	if err := Validate(document); err != nil {
		t.Fatal(err)
	}

	missing := strings.Replace(backgroundTaskRegistration, `,"asset-server-token":"SECRET-TOKEN"`, "", 1)
	rejected, err := Apply(Unreported(), []ItemValue{{Name: "services.background-task", Value: json.RawMessage(missing)}}, true, uuid.New(), at, everyTypedItem())
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(backgroundItem(t, rejected).Value), `"asset-identifier":"A"`) {
		t.Fatalf("a registration without the reported token was accepted: %s", backgroundItem(t, rejected).Value)
	}
}

// A document stored before ingest stopped retaining the token must still read,
// and must come back without it.
func TestStoredBackgroundTaskTokenIsMaskedOnRead(t *testing.T) {
	at := time.Date(2026, 10, 8, 12, 0, 0, 0, time.UTC)
	document, err := Apply(Unreported(), []ItemValue{{Name: "services.background-task", Value: json.RawMessage(backgroundTaskRegistration)}}, true, uuid.New(), at, everyTypedItem())
	if err != nil {
		t.Fatal(err)
	}
	legacy := document
	legacy.Items = append([]Item(nil), document.Items...)
	for index, item := range legacy.Items {
		if item.StatusItem == "services.background-task" {
			legacy.Items[index].Value = json.RawMessage(strings.Replace(string(item.Value), `"asset-identifier":"A"`, `"asset-identifier":"A","asset-server-token":"SECRET-TOKEN"`, 1))
		}
	}
	if !strings.Contains(string(backgroundItem(t, legacy).Value), "SECRET-TOKEN") {
		t.Fatal("fixture did not reproduce a stored token")
	}
	if err := Validate(legacy); err != nil {
		t.Fatalf("a stored document with the token must still be readable: %v", err)
	}
	masked, err := withoutStoredServerTokens(legacy)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(backgroundItem(t, legacy).Value), "SECRET-TOKEN") {
		t.Fatal("masking modified the caller's document instead of a copy")
	}
	if encoded, _ := json.Marshal(masked); strings.Contains(string(encoded), "SECRET-TOKEN") || strings.Contains(string(encoded), "asset-server-token") {
		t.Fatalf("read returned the stored token: %s", encoded)
	}
	if err := Validate(masked); err != nil {
		t.Fatalf("masked document must stay valid for the baseline builder: %v", err)
	}
	baseline, err := BuildSecurityBaseline(masked, nil)
	if err != nil {
		t.Fatal(err)
	}
	if encoded, _ := json.Marshal(baseline); strings.Contains(string(encoded), "SECRET-TOKEN") || strings.Contains(string(encoded), "asset-server-token") || !strings.Contains(string(encoded), `"asset-identifier":"A"`) {
		t.Fatalf("baseline: %s", encoded)
	}
}

// A partial report merges into the stored list. An element carried over from a
// document stored before ingest stopped retaining the token must not keep it.
func TestPartialBackgroundTaskMergeDropsACarriedOverToken(t *testing.T) {
	at := time.Date(2026, 10, 8, 12, 0, 0, 0, time.UTC)
	first, err := Apply(Unreported(), []ItemValue{{Name: "services.background-task", Value: json.RawMessage(backgroundTaskRegistration)}}, true, uuid.New(), at, everyTypedItem())
	if err != nil {
		t.Fatal(err)
	}
	previous := first
	previous.Items = append([]Item(nil), first.Items...)
	for index, item := range previous.Items {
		if item.StatusItem == "services.background-task" {
			previous.Items[index].Value = json.RawMessage(strings.Replace(string(item.Value), `"asset-identifier":"A"`, `"asset-identifier":"A","asset-server-token":"SECRET-TOKEN"`, 1))
		}
	}
	other := `[{"identifier":"B","uid":0,"path":"/Library/b.plist","state":"enabled","type":"daemon","launchd":{"label":"b","program":"/bin/b","checksum":"hash","device-management":{"configuration-identifier":"C","asset-identifier":"B","asset-server-token":"OTHER"}}}]`
	merged, err := Apply(previous, []ItemValue{{Name: "services.background-task", Value: json.RawMessage(other)}}, false, uuid.New(), at.Add(time.Minute), everyTypedItem())
	if err != nil {
		t.Fatal(err)
	}
	item := backgroundItem(t, merged)
	if !strings.Contains(string(item.Value), `"identifier":"A"`) || !strings.Contains(string(item.Value), `"identifier":"B"`) {
		t.Fatalf("partial merge lost an element: %s", item.Value)
	}
	if strings.Contains(string(item.Value), "SECRET-TOKEN") || strings.Contains(string(item.Value), "OTHER") || strings.Contains(string(item.Value), "asset-server-token") {
		t.Fatalf("merged document retained a server token: %s", item.Value)
	}
}

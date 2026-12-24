package command

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/micromdm/plist"
)

func TestInstallPayloadKeepsIntegersAsPlistIntegers(t *testing.T) {
	body, err := installPayload(json.RawMessage(`{"iTunesStoreID":361309726,"Options":{"PurchaseMethod":1}}`))
	if err != nil {
		t.Fatal(err)
	}
	body["RequestType"] = installApplication
	raw, err := plist.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	var back struct {
		ITunesStoreID int64 `plist:"iTunesStoreID"`
		Options       struct {
			PurchaseMethod int64
		}
		RequestType string
	}
	if err := plist.Unmarshal(raw, &back); err != nil || back.ITunesStoreID != 361309726 || back.Options.PurchaseMethod != 1 || back.RequestType != "InstallApplication" {
		t.Fatalf("plist round trip = %+v, %v", back, err)
	}
	if !strings.Contains(string(raw), "<integer>361309726</integer>") {
		t.Fatalf("store id was not written as an integer: %s", raw)
	}
}

func TestInstallPayloadRefusesAnythingButAnAppStoreInstall(t *testing.T) {
	for name, planned := range map[string]string{
		"no store id":   `{"Options":{"PurchaseMethod":1}}`,
		"zero store id": `{"iTunesStoreID":0}`,
		"float id":      `{"iTunesStoreID":1.5}`,
		"string id":     `{"iTunesStoreID":"361309726"}`,
		"request type":  `{"iTunesStoreID":1,"RequestType":"EraseDevice"}`,
		"not an object": `[1]`,
		"trailing":      `{"iTunesStoreID":1} {}`,
	} {
		if _, err := installPayload(json.RawMessage(planned)); !errors.Is(err, ErrManagedAppInstallInvalid) {
			t.Fatalf("%s: %v", name, err)
		}
	}
}

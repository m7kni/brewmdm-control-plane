package agentrollout

import (
	"bytes"
	"encoding/base64"
	"reflect"
	"testing"

	"github.com/google/uuid"
	"github.com/micromdm/plist"
)

func TestTrustProfileHoldsOnlyThePublicPin(t *testing.T) {
	t.Parallel()
	pin := trustPin{instance: uuid.MustParse("11111111-1111-4111-8111-111111111111"), origin: "https://devices.example.test", epoch: 3, publicKey: bytes.Repeat([]byte{4}, 65)}
	raw, err := trustProfile(pin)
	if err != nil {
		t.Fatal(err)
	}
	if again, err := trustProfile(pin); err != nil || !bytes.Equal(raw, again) {
		t.Fatal("the same pin gives different profiles, so it would be sent again and again")
	}
	var profile struct {
		PayloadIdentifier, PayloadScope string
		PayloadRemovalDisallowed        bool
		PayloadContent                  []map[string]any
	}
	if err := plist.Unmarshal(raw, &profile); err != nil {
		t.Fatal(err)
	}
	if profile.PayloadIdentifier != "app.brewmdm.agent-trust" || profile.PayloadIdentifier == profileIdentifier || profile.PayloadScope != "System" || len(profile.PayloadContent) != 2 {
		t.Fatalf("profile = %+v", profile)
	}
	want := map[string]any{"schemaVersion": uint64(1), "instanceId": pin.instance.String(), "origin": pin.origin, "keyEpoch": uint64(3), "publicKey": base64.RawURLEncoding.EncodeToString(pin.publicKey)}
	for index, domain := range []string{"app.brewmdm.agent-trust", "uk.brewmdm.agent-trust"} {
		payload := profile.PayloadContent[index]
		if payload["PayloadType"] != domain || !reflect.DeepEqual(payload["PolicyTrust"], want) {
			t.Errorf("payload %d = %v, want %s with %v", index, payload, domain, want)
		}
	}
}

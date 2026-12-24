package fleetconfig

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
)

func TestPlanTransportSeparatesBase64AndDomainTextBounds(t *testing.T) {
	request := PlanRequest{Root: TransportFile{Path: "fleet.json", ContentBase64: base64.StdEncoding.EncodeToString([]byte(katRoot))}, Files: []TransportFile{{Path: "resources/brewfiles/base.json", ContentBase64: base64.StdEncoding.EncodeToString([]byte(strings.Repeat("a", 4097)))}}}
	raw, err := json.Marshal(request)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = DecodePlanRequest(raw); err != nil {
		t.Fatalf("bounded large binary transport refused: %v", err)
	}
	// The envelope transports exact bytes, not a second permissive domain codec.
	input, err := request.input()
	if err != nil {
		t.Fatal(err)
	}
	if _, err = (Codec{Limits: Limits{MaximumTargets: 100}}).DecodeAndCanonicalize(input); err == nil {
		t.Fatal("invalid domain bytes accepted")
	}
	for _, raw := range []string{
		`{"root":{"path":"fleet.json","contentBase64":"e30=","contentBase64":"e30="},"files":[]}`,
		`{"Root":{"path":"fleet.json","contentBase64":"e30="},"files":[]}`,
		`{"root":{"path":"fleet.json","contentBase64":"e30="},"files":null}`,
		`{"root":{"path":"fleet.json","contentBase64":"e30=","symlink":false},"files":[]}`,
		`{"root":{"path":"fleet.json","contentBase64":"e30="},"files":[]} true`,
		`{"root":{"path":"fleet.json","contentBase64":"e30="},"files":[],"FILES":[]}`,
		`{"root":{"path":"fleet.json","contentBase64":"\ud800"},"files":[]}`,
		`{"root":{"path":"fleet.json","contentBase64":"e30=\n"},"files":[]}`,
	} {
		if _, err = DecodePlanRequest([]byte(raw)); err == nil {
			t.Fatalf("invalid transport accepted: %s", raw)
		}
	}
	request.Files[0].ContentBase64 = base64.StdEncoding.EncodeToString(make([]byte, fleetBounds.ResourceBytes+1))
	raw, _ = json.Marshal(request)
	if _, err = DecodePlanRequest(raw); err == nil {
		t.Fatal("decoded file bound bypassed")
	}
}

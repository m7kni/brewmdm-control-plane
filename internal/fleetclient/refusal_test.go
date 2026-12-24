package fleetclient

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	adminapi "github.com/m7kni/brewmdm-control-plane/api"
)

func TestRefusedPlanShowsTheServersReason(t *testing.T) {
	bounds, err := adminapi.FleetConfigLimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	const reason = `Group macs: another group here already has this name. Adopt it, rename or delete it, or choose another name in Git.`
	for name, test := range map[string]struct {
		status       int
		code, cause  string
		shown, never string
	}{
		"refused plan":        {422, "unrepresentable-resource", reason, reason, ""},
		"control characters":  {422, "unrepresentable-resource", "Group \u202e\x1b[31m", `Group \u202e\x1b[31m`, "\x1b"},
		"reflected token":     {422, "unrepresentable-resource", "Bearer fixture-token", "", "fixture-token"},
		"over the limit":      {422, "unrepresentable-resource", strings.Repeat("x", int(bounds.GeneralStringUTF8Bytes)+1), "", "xxx"}, // #nosec G115 -- the limits loader validates every bound below MaxInt64.
		"Owner needed":        {403, "owner-required", "Setting sample: only an Owner may change it.", "only an Owner may change it.", ""},
		"another refusal":     {403, "forbidden", "private detail", "", "private detail"},
		"unknown error code":  {422, "proxy-error", "private detail", "", "private detail"},
		"unexpected response": {502, "unrepresentable-resource", "private detail", "", "private detail"},
	} {
		t.Run(name, func(t *testing.T) {
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.Header().Set("Cache-Control", "no-store")
				w.WriteHeader(test.status)
				_ = json.NewEncoder(w).Encode(map[string]any{"error": test.code, "cause": test.cause, "retryable": false})
			}))
			defer server.Close()
			client, err := New(server.URL, "fixture-token", server.Client().Transport)
			if err != nil {
				t.Fatal(err)
			}
			_, err = client.Plan(t.Context(), fixture(t))
			if err == nil {
				t.Fatal("refused plan accepted")
			}
			machine, e := json.Marshal(err)
			if e != nil {
				t.Fatal(e)
			}
			if !strings.Contains(err.Error(), test.shown) {
				t.Errorf("message lost the reason %q: %s", test.shown, err)
			}
			var decoded struct{ Cause string }
			if e = json.Unmarshal(machine, &decoded); e != nil {
				t.Fatal(e)
			}
			if test.shown != "" && decoded.Cause != test.cause {
				t.Errorf("machine output lost the reason: %s", machine)
			}
			if test.never != "" && (strings.Contains(err.Error(), test.never) || strings.Contains(string(machine), test.never)) {
				t.Errorf("unsafe text shown: %q %s", err, machine)
			}
		})
	}
}

package applebusiness

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"os"
	"os/exec"
	"sync/atomic"
	"testing"
	"time"
)

func TestTransportDoesNotLogCredentials(t *testing.T) {
	const child = "BREWMDM_APPLE_BUSINESS_DEBUG_TEST_CHILD"
	if os.Getenv(child) == "1" {
		testAuthenticatedOrgDeviceRead(t, true)
		return
	}
	binary, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, level := range []string{"1", "2"} {
		t.Run("http2debug="+level, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
			defer cancel()
			// HTTP/2 reads the debug levels at process startup. The server
			// offers h2; the fixture uses NewClient's actual transport policy.
			cmd := exec.CommandContext(ctx, binary, "-test.run=^TestTransportDoesNotLogCredentials$") // #nosec G204 -- reruns this test binary.
			cmd.Env = append(os.Environ(), child+"=1", "GODEBUG=http2client=1,http2server=1,http2debug="+level)
			output, err := cmd.CombinedOutput()
			// Never print the capture. At level 2 the frame dump can show the
			// OAuth form (assertion first) and the JSON token response.
			for _, marker := range []struct{ name, text string }{
				{"bearer", fixtureBearer},
				{"assertion form", "client_assertion="},
				{"token response", "access_token"},
			} {
				if bytes.Contains(output, []byte(marker.text)) {
					t.Errorf("debug output contained the synthetic %s", marker.name)
				}
			}
			if err != nil {
				t.Fatalf("authenticated read over HTTP/1.1 did not pass in the debug subprocess: %v", err)
			}
		})
	}
}

func TestTransportDoesNotReplayReadAfterConnectionLoss(t *testing.T) {
	material, _ := fixtureMaterial(t, "a")
	var unavailable atomic.Bool
	var reads atomic.Int32
	server := newFixtureServer(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/auth/oauth2/token":
			replyJSON(w, validTokenJSON)
		case "/v1/orgDevices":
			if r.Header.Get("Authorization") != "Bearer "+fixtureBearer {
				t.Error("expected an authenticated resource read")
			}
			if reads.Add(1) == 2 {
				// The server received the GET, but closes before writing any
				// response. Without the fix this is a reused connection, so
				// Go retries the GET with the old bearer after custody loss.
				unavailable.Store(true)
				conn, _, err := w.(http.Hijacker).Hijack()
				if err != nil {
					t.Error("could not drop the fixture connection")
					return
				}
				_ = conn.Close()
				return
			}
			replyJSON(w, `{"data":[]}`)
		default:
			t.Error("unexpected fixture endpoint")
			w.WriteHeader(http.StatusNotFound)
		}
	})
	c := fixtureClient(t, server, "instance-a", "custody/a", func(context.Context, InstanceID, CredentialPath) (CredentialMaterial, error) {
		if unavailable.Load() {
			return CredentialMaterial{}, ErrCredentialUnavailable
		}
		return material, nil
	})
	if _, err := c.ListOrgDevices(t.Context(), PageCursor{}); err != nil {
		t.Fatalf("initial authenticated read failed: %v", err)
	}
	page, err := c.ListOrgDevices(t.Context(), PageCursor{})
	if n := reads.Load(); n != 2 {
		t.Errorf("transport replayed the read: server received %d requests, want 2", n)
	}
	if !errors.Is(err, ErrUpstream) || page.Devices != nil || page.Next.HasNext() {
		t.Errorf("connection loss must return an upstream failure without an observation: %v", err)
	}
	if _, err := c.ListOrgDevices(t.Context(), PageCursor{}); !errors.Is(err, ErrCredentialUnavailable) || reads.Load() != 2 {
		t.Errorf("an explicit subsequent call must resolve current custody before sending: %v", err)
	}
}

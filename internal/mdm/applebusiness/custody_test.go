package applebusiness

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func newFixtureServer(t *testing.T, handler http.HandlerFunc) *httptest.Server {
	t.Helper()
	s := httptest.NewTLSServer(handler)
	t.Cleanup(s.Close)
	return s
}

func TestCacheExpiryAndInstanceFence(t *testing.T) {
	a, _ := fixtureMaterial(t, "a")
	b, _ := fixtureMaterial(t, "b")
	rotated, _ := fixtureMaterial(t, "rotated")
	b.Version = a.Version // A version does not identify an instance.
	var exchanged atomic.Int32
	server := newFixtureServer(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/auth/oauth2/token":
			if r.ParseForm() != nil {
				t.Error("could not read synthetic exchange")
				return
			}
			suffix := strings.TrimPrefix(r.PostForm.Get("client_id"), "BUSINESSAPI.synthetic-")
			n := exchanged.Add(1)
			ttl := 3600
			if n == 1 {
				ttl = 600
			}
			replyJSON(w, fmt.Sprintf(`{"access_token":%q,"token_type":"Bearer","scope":"business.api","expires_in":%d}`, fmt.Sprintf("%s-%d", suffix, n), ttl))
		case "/v1/orgDevices":
			// Expose fixture token selection as the observable resource returned.
			replyJSON(w, fmt.Sprintf(`{"data":[{"type":"orgDevices","id":%q,"attributes":{}}]}`, strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")))
		default:
			t.Error("unexpected request")
		}
	})
	ac := fixtureClient(t, server, "instance-a", "shared-reference", func(context.Context, InstanceID, CredentialPath) (CredentialMaterial, error) {
		return a, nil
	})
	bc := fixtureClient(t, server, "instance-b", "shared-reference", func(context.Context, InstanceID, CredentialPath) (CredentialMaterial, error) {
		return b, nil
	})
	clock := fixtureTime
	ac.now = func() time.Time { return clock }
	read := func(c *Client, want OrgDeviceID) DeviceRef {
		t.Helper()
		page, err := c.ListOrgDevices(t.Context(), PageCursor{})
		if err != nil || len(page.Devices) != 1 || page.Devices[0].Ref.ID() != want {
			t.Fatalf("did not read the device linked to the right fixture bearer: %v", err)
		}
		return page.Devices[0].Ref
	}
	ref := read(ac, "a-1")
	read(bc, "b-2")
	if _, err := bc.ReadActivationLock(t.Context(), ref); !errors.Is(err, ErrUntrustedReference) {
		t.Fatalf("cross-instance reference error: %v", err)
	}
	clock = fixtureTime.Add(9 * time.Minute)
	read(ac, "a-1")
	clock = fixtureTime.Add(10 * time.Minute)
	read(ac, "a-3")
	a = rotated
	if _, err := ac.ReadActivationLock(t.Context(), ref); !errors.Is(err, ErrUntrustedReference) {
		t.Fatalf("old-version reference error: %v", err)
	}
	read(ac, "rotated-4")
	clock = rotated.ExpiresAt
	status, err := ac.CredentialStatus(t.Context())
	if !status.ExpiresAt.Equal(clock) || !errors.Is(err, ErrCredentialExpired) {
		t.Fatalf("expiry metadata was not available on expiry: %v", err)
	}
	if _, err := ac.ListOrgDevices(t.Context(), PageCursor{}); !errors.Is(err, ErrCredentialExpired) || exchanged.Load() != 4 {
		t.Fatalf("expired custody was not blocked before the exchange: %v", err)
	}
}

func TestRotationDuringRead(t *testing.T) {
	for _, rotateAt := range []string{"/auth/oauth2/token", "/v1/orgDevices"} {
		t.Run(rotateAt, func(t *testing.T) {
			old, _ := fixtureMaterial(t, "old")
			newMaterial, _ := fixtureMaterial(t, "new")
			var current atomic.Pointer[CredentialMaterial]
			current.Store(&old)
			var reads atomic.Int32
			server := newFixtureServer(t, func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == rotateAt {
					current.Store(&newMaterial)
				}
				switch r.URL.Path {
				case "/auth/oauth2/token":
					replyJSON(w, `{"access_token":"synthetic.bearer","token_type":"Bearer","scope":"business.api","expires_in":3600}`)
				case "/v1/orgDevices":
					reads.Add(1)
					replyJSON(w, `{"data":[]}`)
				default:
					t.Error("unexpected request")
				}
			})
			c := fixtureClient(t, server, "instance-a", "custody/a", func(context.Context, InstanceID, CredentialPath) (CredentialMaterial, error) {
				return *current.Load(), nil
			})
			page, err := c.ListOrgDevices(t.Context(), PageCursor{})
			if !errors.Is(err, ErrCredentialChanged) || page.Devices != nil || page.Next.HasNext() {
				t.Fatalf("operation crossed credential versions: %v", err)
			}
			if rotateAt == "/auth/oauth2/token" && reads.Load() != 0 {
				t.Fatal("the old bearer was sent after rotation during exchange")
			}
		})
	}
}

func TestCustodyAndUnauthorizedErrorsAreSafe(t *testing.T) {
	material, _ := fixtureMaterial(t, "a")
	var unavailable bool
	var exchanges, reads atomic.Int32
	const diagnostic = "synthetic-sensitive-diagnostic"
	server := newFixtureServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/auth/oauth2/token" {
			if exchanges.Add(1) == 1 {
				replyJSON(w, `{"access_token":"first.synthetic","token_type":"Bearer","scope":"business.api","expires_in":3600}`)
				return
			}
			replyJSON(w, `{"access_token":"second.synthetic","token_type":"Bearer","scope":"business.api","expires_in":3600}`)
			return
		}
		if reads.Add(1) == 1 {
			http.Error(w, diagnostic, http.StatusUnauthorized)
			return
		}
		if r.Header.Get("Authorization") != "Bearer second.synthetic" {
			t.Error("the rejected bearer was reused")
		}
		replyJSON(w, `{"data":[]}`)
	})
	c := fixtureClient(t, server, "instance-a", "custody/a", func(context.Context, InstanceID, CredentialPath) (CredentialMaterial, error) {
		if unavailable {
			return material, errors.New(diagnostic)
		}
		return material, nil
	})
	if _, err := c.ListOrgDevices(t.Context(), PageCursor{}); !errors.Is(err, ErrUnauthorized) || strings.Contains(fmt.Sprint(err), diagnostic) || reads.Load() != 1 || exchanges.Load() != 1 {
		t.Fatal("401 must return a sanitised error without replay")
	}
	if _, err := c.ListOrgDevices(t.Context(), PageCursor{}); err != nil || exchanges.Load() != 2 {
		t.Fatalf("next call must exchange after a 401: %v", err)
	}
	unavailable = true
	if _, err := c.ListOrgDevices(t.Context(), PageCursor{}); !errors.Is(err, ErrCredentialUnavailable) || strings.Contains(fmt.Sprint(err), diagnostic) || reads.Load() != 2 {
		t.Fatal("resolver failure must return a sanitised error without using any cached token")
	}
	for _, formatted := range []string{fmt.Sprintf("%#v", c), fmt.Sprintf("%+v", material), fmt.Sprintf("%q", c.path)} {
		if strings.Contains(formatted, "custody/a") || strings.Contains(formatted, material.Version) || strings.Contains(formatted, "PRIVATE KEY") || strings.Contains(formatted, "synthetic-key") {
			t.Fatal("credential fields appeared in diagnostic output")
		}
	}
	encoded, err := json.Marshal(material)
	if err != nil || string(encoded) != "{}" {
		t.Fatal("credential material appeared in JSON output")
	}
}

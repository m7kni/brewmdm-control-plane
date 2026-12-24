package applebusiness

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync/atomic"
	"testing"
)

const validTokenJSON = `{"access_token":"synthetic.bearer","token_type":"Bearer","scope":"business.api","expires_in":3600}`

func TestDeviceReferencesReadOnlyWithTrustedPaths(t *testing.T) {
	// Response shape adapted from Apple's list example, with synthetic IDs and
	// an untrusted next link. The sparse fields below come from Apple's query
	// parameter allowlist, not the OrgDevice response attribute schema.
	// https://developer.apple.com/documentation/applebusinessapi/get-org-devices
	firstPage, err := os.ReadFile("testdata/get-org-devices.json")
	if err != nil {
		t.Fatal(err)
	}
	material, _ := fixtureMaterial(t, "a")
	var locks atomic.Int32
	server := newFixtureServer(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/auth/oauth2/token":
			replyJSON(w, validTokenJSON)
		case "/v1/orgDevices":
			query := r.URL.Query()
			want := url.Values{"limit": {"100"}, "fields[orgDevices]": {"serialNumber,productFamily"}}
			if query.Get("cursor") != "" {
				want.Set("cursor", "fixture+cursor/=")
			}
			if query.Encode() != want.Encode() {
				t.Error("listing must use documented sparse fields and preserve fields and limit across pages")
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			if query.Get("cursor") == "" {
				replyJSON(w, string(firstPage))
				return
			}
			replyJSON(w, `{"data":[]}`)
		case "/v1/orgDevices/org-device-1/relationships/assignedServer":
			replyJSON(w, `{"data":{"type":"mdmServers","id":"mdm-server-1"}}`)
		case "/v1/orgDevices/org-device-1/activationLockStatus":
			switch locks.Add(1) {
			case 1:
				replyJSON(w, `{"data":{"type":"activationLockStatus","id":"org-device-1","attributes":{"isLocked":true,"lockType":"MDM"}}}`)
			case 2:
				replyJSON(w, `{"data":{"type":"activationLockStatus","id":"org-device-1","attributes":{"isLocked":false,"lockType":"NONE"}}}`)
			case 3:
				replyJSON(w, `{"data":{"type":"activationLockStatus","id":"org-device-1","attributes":{}}}`)
			case 4:
				replyJSON(w, `{"data":{"type":"activationLockStatus","id":"org-device-1","attributes":{"lockType":"MDM"}}}`)
			default:
				replyJSON(w, `{"data":{"type":"activationLockStatus","id":"other-device","attributes":{"isLocked":false}}}`)
			}
		default:
			t.Error("unexpected device endpoint")
			w.WriteHeader(http.StatusNotFound)
		}
	})
	c := fixtureClient(t, server, "instance-a", "custody/a", func(context.Context, InstanceID, CredentialPath) (CredentialMaterial, error) {
		return material, nil
	})
	initial, err := c.ListOrgDevices(t.Context(), PageCursor{})
	if err != nil || !initial.Next.HasNext() || len(initial.Devices) != 1 {
		t.Fatalf("missing device or continuation: %v", err)
	}
	observed := initial.Devices[0]
	if observed.Ref.ID() != "org-device-1" || observed.SerialNumber != "different-serial" || observed.ProductFamily != "Mac" {
		t.Fatal("did not observe the documented resource and requested attributes")
	}
	if observed.MigrationCapable != nil || observed.MigrationStatus != "" || observed.MigrationDeadline != nil {
		t.Fatal("absent migration fields must stay unknown")
	}
	next, err := c.ListOrgDevices(t.Context(), initial.Next)
	if err != nil || len(next.Devices) != 0 || next.Next.HasNext() {
		t.Fatalf("could not finish listing via the trusted continuation: %v", err)
	}
	serverID, err := c.ReadAssignedServer(t.Context(), observed.Ref)
	if err != nil || serverID != "mdm-server-1" {
		t.Fatalf("could not read the expected server linkage: %v", err)
	}
	for _, want := range []struct {
		locked   bool
		lockType ActivationLockType
	}{{true, ActivationLockMDM}, {false, ActivationLockNone}} {
		lock, err := c.ReadActivationLock(t.Context(), observed.Ref)
		if err != nil || lock.Device != observed.Ref || lock.Locked == nil || *lock.Locked != want.locked || lock.LockType != want.lockType || !lock.ObservedAt.Equal(fixtureTime) {
			t.Fatalf("incorrect Activation Lock observation: %v", err)
		}
	}
	unknown, err := c.ReadActivationLock(t.Context(), observed.Ref)
	if err != nil || unknown.Device != observed.Ref || unknown.Locked != nil || unknown.LockType != "" || !unknown.ObservedAt.Equal(fixtureTime) {
		t.Fatalf("omitted lock state did not remain unknown: %v", err)
	}
	for _, reason := range []string{"lock type with no state", "mismatched device"} {
		if _, err := c.ReadActivationLock(t.Context(), observed.Ref); !errors.Is(err, ErrInvalidResponse) {
			t.Fatalf("accepted %s: %v", reason, err)
		}
	}
	material.Version = "new-revision"
	if _, err := c.ListOrgDevices(t.Context(), initial.Next); !errors.Is(err, ErrUntrustedReference) {
		t.Fatalf("cursor from another credential version was accepted: %v", err)
	}
}

func TestEndpointAndResponseBounds(t *testing.T) {
	material, _ := fixtureMaterial(t, "a")
	for _, tc := range []struct {
		name      string
		tokenJSON string
		redirect  bool
		oversized bool
		want      error
	}{
		{name: "redirect", tokenJSON: validTokenJSON, redirect: true, want: ErrUpstream},
		{name: "oversized chunked body", tokenJSON: validTokenJSON, oversized: true, want: ErrInvalidResponse},
		{name: "foreign scope", tokenJSON: strings.Replace(validTokenJSON, "business.api", "school.api", 1), want: ErrInvalidResponse},
		{name: "overlong TTL", tokenJSON: strings.Replace(validTokenJSON, "3600", "3601", 1), want: ErrInvalidResponse},
		{name: "malformed bearer", tokenJSON: strings.Replace(validTokenJSON, "synthetic.bearer", "bad bearer", 1), want: ErrInvalidResponse},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := newFixtureServer(t, func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/auth/oauth2/token":
					replyJSON(w, tc.tokenJSON)
				case "/v1/orgDevices":
					switch {
					case tc.redirect:
						// Same-origin is still not an admitted endpoint.
						http.Redirect(w, r, "/unexpected", http.StatusTemporaryRedirect)
					case tc.oversized:
						replyJSON(w, `{"data":[]}`)
						w.(http.Flusher).Flush()
						_, _ = fmt.Fprint(w, strings.Repeat(" ", 1048576))
					default:
						t.Error("the client used a token from an invalid exchange")
					}
				default:
					t.Error("the client followed a redirect to an unadmitted path")
				}
			})
			c := fixtureClient(t, server, "instance-a", "custody/a", func(context.Context, InstanceID, CredentialPath) (CredentialMaterial, error) {
				return material, nil
			})
			page, err := c.ListOrgDevices(t.Context(), PageCursor{})
			if !errors.Is(err, tc.want) || page.Devices != nil || page.Next.HasNext() {
				t.Fatalf("unexpected result of bounded request: %v", err)
			}
		})
	}
}

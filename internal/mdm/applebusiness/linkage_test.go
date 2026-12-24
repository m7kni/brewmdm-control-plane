package applebusiness

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"testing"
)

// The server's device relationship is the instance's own linkage
// (https://developer.apple.com/documentation/applebusinessapi/get-all-device-ids-for-an-mdmserver):
// device IDs only, paged by meta.paging.nextCursor, limit at most 1000.
func TestListServerDevicesPagesTheOwnServerLinkage(t *testing.T) {
	material, _ := fixtureMaterial(t, "a")
	server := newFixtureServer(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/auth/oauth2/token":
			replyJSON(w, validTokenJSON)
		case "/v1/mdmServers/server-1/relationships/devices":
			query := r.URL.Query()
			want := url.Values{"limit": {"1000"}}
			if query.Get("cursor") != "" {
				want.Set("cursor", "server+cursor/=")
			}
			if query.Encode() != want.Encode() {
				t.Error("linkage paging must keep the limit and pass only Apple's cursor")
			}
			if query.Get("cursor") == "" {
				replyJSON(w, `{"data":[{"type":"orgDevices","id":"device-a"}],"links":{"next":"https://attacker.invalid/next"},"meta":{"paging":{"nextCursor":"server+cursor/=","limit":1000}}}`)
				return
			}
			replyJSON(w, `{"data":[{"type":"orgDevices","id":"device-b"}],"meta":{"paging":{"limit":1000}}}`)
		case "/v1/orgDevices":
			replyJSON(w, `{"data":[{"type":"orgDevices","id":"device-a","attributes":{}}],"meta":{"paging":{"nextCursor":"org-cursor","limit":100}},"links":{"next":"x"}}`)
		case "/v1/mdmServers/server-2/relationships/devices":
			t.Error("a cursor from one server paged another")
		default:
			t.Error("unexpected fixture endpoint")
			w.WriteHeader(http.StatusNotFound)
		}
	})
	c := fixtureClient(t, server, "instance-a", "custody/a", func(context.Context, InstanceID, CredentialPath) (CredentialMaterial, error) {
		return material, nil
	})
	first, err := c.ListServerDevices(t.Context(), "server-1", PageCursor{})
	if err != nil || len(first.Devices) != 1 || first.Devices[0].ID() != "device-a" || !first.Next.HasNext() {
		t.Fatalf("first linkage page %v", err)
	}
	second, err := c.ListServerDevices(t.Context(), "server-1", first.Next)
	if err != nil || len(second.Devices) != 1 || second.Devices[0].ID() != "device-b" || second.Next.HasNext() {
		t.Fatalf("second linkage page %v", err)
	}
	if _, err := c.ListServerDevices(t.Context(), "server-2", first.Next); !errors.Is(err, ErrUntrustedReference) {
		t.Fatalf("another server's cursor: %v", err)
	}
	if _, err := c.ListOrgDevices(t.Context(), first.Next); !errors.Is(err, ErrUntrustedReference) {
		t.Fatalf("a linkage cursor paged the organisation listing: %v", err)
	}
	org, err := c.ListOrgDevices(t.Context(), PageCursor{})
	if err != nil || !org.Next.HasNext() {
		t.Fatalf("organisation page %v", err)
	}
	if _, err := c.ListServerDevices(t.Context(), "server-1", org.Next); !errors.Is(err, ErrUntrustedReference) {
		t.Fatalf("an organisation cursor paged the linkage: %v", err)
	}
	if _, err := c.ListServerDevices(t.Context(), "../server", PageCursor{}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("path segment server: %v", err)
	}
}

// The single-device read carries no field allowlist, so the migration
// attributes Apple documents on OrgDevice.Attributes arrive when Apple sends
// them; when it omits them they stay unknown, never false.
func TestReadOrgDeviceKeepsOmittedMigrationAttributesUnknown(t *testing.T) {
	material, _ := fixtureMaterial(t, "a")
	reads := 0
	server := newFixtureServer(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/auth/oauth2/token":
			replyJSON(w, validTokenJSON)
		case "/v1/orgDevices":
			replyJSON(w, `{"data":[{"type":"orgDevices","id":"device-a","attributes":{"serialNumber":"SYNTHETIC1"}}]}`)
		case "/v1/orgDevices/device-a":
			if r.URL.RawQuery != "" {
				t.Error("the single-device read must not restrict fields")
			}
			reads++
			if reads == 1 {
				replyJSON(w, `{"data":{"type":"orgDevices","id":"device-a","attributes":{"serialNumber":"SYNTHETIC1","productFamily":"Mac","isMdmMigrationCapable":true,"mdmMigrationStatus":"REQUESTED","mdmMigrationDeadlineDateTime":"2026-02-01T00:00:00Z"}}}`)
				return
			}
			replyJSON(w, `{"data":{"type":"orgDevices","id":"device-a","attributes":{"serialNumber":"SYNTHETIC1"}}}`)
		default:
			t.Error("unexpected fixture endpoint")
			w.WriteHeader(http.StatusNotFound)
		}
	})
	c := fixtureClient(t, server, "instance-a", "custody/a", func(context.Context, InstanceID, CredentialPath) (CredentialMaterial, error) {
		return material, nil
	})
	page, err := c.ListOrgDevices(t.Context(), PageCursor{})
	if err != nil || len(page.Devices) != 1 {
		t.Fatal(err)
	}
	ref := page.Devices[0].Ref
	detail, err := c.ReadOrgDevice(t.Context(), ref)
	if err != nil || detail.MigrationCapable == nil || !*detail.MigrationCapable || detail.MigrationStatus != MigrationRequested || detail.MigrationDeadline == nil {
		t.Fatalf("documented migration attributes were not read: %v", err)
	}
	detail, err = c.ReadOrgDevice(t.Context(), ref)
	if err != nil || detail.MigrationCapable != nil || detail.MigrationStatus != "" || detail.MigrationDeadline != nil {
		t.Fatalf("omitted migration attributes must stay unknown: %v", err)
	}
	other := fixtureClient(t, server, "instance-b", "custody/b", func(context.Context, InstanceID, CredentialPath) (CredentialMaterial, error) {
		return material, nil
	})
	if _, err := other.ReadOrgDevice(t.Context(), ref); !errors.Is(err, ErrUntrustedReference) {
		t.Fatalf("another client's reference: %v", err)
	}
}

package pkgcatalogue_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/inventory"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue"
	"github.com/micromdm/plist"
)

func TestMountedVendorManifestCachePolicy(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name     string
		standing bool
		cache    string
	}{
		{name: "standing", standing: true, cache: "no-store"},
		{name: "manual", cache: "public, immutable, max-age=31536000"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newVendorFixture(t)
			raw, source := f.publish(t, "/downloads/Example-1.2.3.pkg", "1.2.3")
			digest := sha256.Sum256(raw)
			revision, created, err := f.service.ImportRevision(f.ctx, f.owner, f.item, source, &digest)
			if err != nil || !created {
				t.Fatalf("import created = %t, error = %v", created, err)
			}
			revision = f.approve(t, revision)
			e := f.mac(t, 8191)
			if tc.standing {
				assign(t, f.deliveryFixture, "group", f.group(t, e), pkgcatalogue.PolicyFixed, revision.ID)
				if _, err := inventory.NewService(f.h.ApplicationPool()).Enqueue(f.ctx, f.owner, e.String(), "InstalledApplicationList"); err != nil {
					t.Fatal(err)
				}
				f.answerStandingInventory(t, e, apps())
				worker, err := pkgcatalogue.NewAssignmentSweep(f.service)
				if err != nil {
					t.Fatal(err)
				}
				if err := worker.Tick(f.ctx); err != nil {
					t.Fatal(err)
				}
			} else {
				assign(t, f.deliveryFixture, "enrolment", e, pkgcatalogue.PolicyFixed, revision.ID)
				f.reconcile(t)
				f.answerInventory(t, e, apps())
				if result := f.reconcile(t); result.Queued != 1 {
					t.Fatalf("reconcile = %+v; want one delivery", result)
				}
			}

			reply, err := f.queue.ReportAndNext(f.ctx, e, command.Result{Status: "Idle"})
			if err != nil || reply.Command == nil || reply.Command.RequestType != "InstallEnterpriseApplication" {
				t.Fatalf("active assignment did not send the install: %v", err)
			}
			var install struct{ Command struct{ ManifestURL string } }
			if err := plist.Unmarshal(reply.Body, &install); err != nil {
				t.Fatal(err)
			}
			const origin = "https://console.example.test"
			path, ok := strings.CutPrefix(install.Command.ManifestURL, origin)
			if !ok || !strings.HasPrefix(path, "/mdm/v1/applications/") {
				t.Fatal("install did not name a manifest on the fixture origin")
			}
			router := chi.NewRouter()
			if err := httpapi.MountMDMApplicationRoutes(router, httpapi.MDMApplicationRoutesConfig{
				Sessions: auth.NewStore(f.h.ApplicationPool()), Service: f.apps,
				ExpectedOrigin: origin, ManifestBytes: 1 << 20,
			}); err != nil {
				t.Fatal(err)
			}
			response := httptest.NewRecorder()
			router.ServeHTTP(response, httptest.NewRequestWithContext(f.ctx, http.MethodGet, path, nil))
			if response.Code != http.StatusOK {
				t.Fatalf("manifest status = %d; want 200", response.Code)
			}
			if body := response.Body.Bytes(); !bytes.Contains(body, []byte(source)) || !bytes.Contains(body, []byte(hex.EncodeToString(digest[:]))) {
				t.Fatal("response did not contain the approved vendor manifest")
			}
			if got := response.Header().Values("Cache-Control"); len(got) != 1 || got[0] != tc.cache {
				t.Fatalf("Cache-Control = %q; want exactly %q", got, tc.cache)
			}
		})
	}
}

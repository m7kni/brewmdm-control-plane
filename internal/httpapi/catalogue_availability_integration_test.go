package httpapi

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/availabilityindex"
	"github.com/m7kni/brewmdm-control-plane/internal/availabilityindex/embedded"
	"github.com/m7kni/brewmdm-control-plane/internal/catalogue"
)

// A server answers for a package from the list built into it, before any device has reported.
func TestCatalogueAnswersPackageAvailabilityFromTheBuiltInList(t *testing.T) {
	t.Parallel()
	f := newEndpointAuditFixture(t)
	pool := f.h.ApplicationPool()
	shipped, err := embedded.Registry()
	if err != nil {
		t.Fatal(err)
	}
	limits, err := adminapi.AvailabilityIndexLimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	service, err := catalogue.NewAvailabilityService(pool)
	if err != nil {
		t.Fatal(err)
	}
	router := chi.NewRouter()
	if err := MountCatalogueBrowserRoutes(router, CatalogueBrowserRoutesConfig{Sessions: auth.NewStore(pool), Service: &catalogueRouteService{}, Availability: service, ExpectedOrigin: endpointTestOrigin,
		JustificationUTF8Bytes: 120, RejectionReasonUTF8Bytes: 80, CursorUTF8Bytes: 512, AvailabilityPageItems: 10}); err != nil {
		t.Fatal(err)
	}
	read := func(kind, identity string, want int) map[string]string {
		t.Helper()
		request := endpointSecretOwnerRequest(http.MethodGet, "/api/v1/catalogue/availability/package?"+url.Values{"kind": {kind}, "identity": {identity}}.Encode(), "")
		request.Header.Del("Content-Type")
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request.WithContext(f.ctx))
		if response.Code != want {
			t.Fatalf("%s %s = %d %.300s, want %d", kind, identity, response.Code, response.Body, want)
		}
		var answer struct {
			Items []catalogue.AvailabilityValue `json:"items"`
		}
		if err := json.Unmarshal(response.Body.Bytes(), &answer); err != nil {
			t.Fatal(err)
		}
		statuses := map[string]string{}
		for _, item := range answer.Items {
			if item.PackageKind != kind || item.PackageIdentity != identity {
				t.Fatalf("answer for %s %s = %+v", kind, identity, item)
			}
			statuses[item.Platform+"/"+item.Architecture] = item.Status
		}
		return statuses
	}
	cells := []string{"macos/arm64", "macos/x86_64", "linux/arm64", "linux/x86_64"}
	if got := read("formula", "homebrew/core/jq", http.StatusOK); len(got) != len(cells) || got["macos/arm64"] != "unknown" {
		t.Fatalf("jq before the list is published = %v, want unknown in every cell", got)
	}

	// The shipped entries under today's date, so that the age of the list in the repository cannot
	// decide this test.
	now := time.Now().UTC().Truncate(time.Second)
	payload, err := availabilityindex.Encode(availabilityindex.Source{BuiltAt: now, SourceAsOf: now, GeneratorVersion: "test-1", Entries: shipped.Entries()}, limits)
	if err != nil {
		t.Fatal(err)
	}
	registry, err := availabilityindex.Parse(payload, limits)
	if err != nil {
		t.Fatal(err)
	}
	if result, err := service.PublishEmbeddedRegistry(f.ctx, registry, now); err != nil || result.Outcome != catalogue.EmbeddedBaselinePublished || result.Skipped != 0 {
		t.Fatalf("publish = %+v, %v", result, err)
	}

	if got := read("formula", "homebrew/core/jq", http.StatusOK); got["macos/arm64"] != "bottle" {
		t.Fatalf("jq = %v, want a bottle for Apple silicon", got)
	}
	// One package of each distinct answer in the list, against the list itself.
	seen := map[[4]string]bool{}
	for _, entry := range shipped.Entries() {
		var want [4]string
		for index := range cells {
			switch bit := uint8(1) << index; {
			case entry.KnownMask&bit == 0:
				want[index] = "unknown"
			case entry.HardRefusedMask&bit != 0:
				want[index] = "hard-refused"
			case entry.BottleMask&bit != 0:
				want[index] = "bottle"
			default:
				want[index] = "no-bottle"
			}
		}
		if seen[want] {
			continue
		}
		seen[want] = true
		tap := "homebrew/core/"
		if entry.Kind == availabilityindex.KindCask {
			tap = "homebrew/cask/"
		}
		got := read(string(entry.Kind), tap+entry.Identity, http.StatusOK)
		for index, cell := range cells {
			if got[cell] != want[index] {
				t.Errorf("%s %s on %s = %q, want %q", entry.Kind, entry.Identity, cell, got[cell], want[index])
			}
		}
	}
	if len(seen) < 5 {
		t.Fatalf("the shipped list holds %d distinct answers, want a real one", len(seen))
	}
	if got := read("formula", "homebrew/core/no-such-formula", http.StatusOK); got["macos/arm64"] != "unknown" {
		t.Fatalf("a formula that is not in the list = %v, want unknown", got)
	}
	read("formula", "jq", http.StatusBadRequest)
	read("tap", "homebrew/core/jq", http.StatusBadRequest)
}

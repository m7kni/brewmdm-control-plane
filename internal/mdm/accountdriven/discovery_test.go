package accountdriven

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
)

const testOrigin = "https://devices.example.test"

func fixedOffer(offer Offer) OfferSource {
	return func(context.Context) (Offer, error) { return offer, nil }
}

func serveDiscovery(t *testing.T, source OfferSource, method, target string) *httptest.ResponseRecorder {
	t.Helper()
	handler, err := NewDiscoveryHandler(testOrigin, source)
	if err != nil {
		t.Fatal(err)
	}
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, httptest.NewRequest(method, testOrigin+target, nil))
	if recorder.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("%s %s: Cache-Control = %q, want no-store", method, target, recorder.Header().Get("Cache-Control"))
	}
	return recorder
}

// The device paths are stored by enrolled devices and named in the reviewed
// design, so they are pinned here.
func TestAccountDrivenPathsAndVersionsAreFrozen(t *testing.T) {
	t.Parallel()
	paths := map[string]string{
		DiscoveryPath:        "/.well-known/com.apple.remotemanagement",
		EnrollmentPath:       "/mdm/v1/account-driven/enrol",
		AuthenticationPath:   "/mdm/v1/account-driven/authenticate",
		EmployeeCallbackPath: "/mdm/v1/account-driven/employee/callback",
	}
	for got, want := range paths {
		if got != want {
			t.Errorf("path %q, want %q", got, want)
		}
	}
	for mode, want := range map[Mode]string{ModeBYOD: "mdm-byod", ModeADDE: "mdm-adde"} {
		if got, ok := mode.Version(); !ok || got != want {
			t.Errorf("%s Version() = %q, %t; want %q", mode, got, ok, want)
		}
	}
	for _, mode := range []Mode{"", "byod", "adde", "OTA"} {
		if _, ok := mode.Version(); ok {
			t.Errorf("mode %q has a discovery version", mode)
		}
	}
}

// Apple's discovery response is an object with exactly the key Servers, holding
// one entry with exactly Version and BaseURL.
func TestDiscoveryDocumentHasAppleKeysAndOneServer(t *testing.T) {
	t.Parallel()
	offer := fixedOffer(Offer{Mac: ModeADDE, IPhone: ModeBYOD, IPad: ModeBYOD})
	for family, version := range map[string]string{"Mac": "mdm-adde", "iPhone": "mdm-byod", "iPad": "mdm-byod"} {
		recorder := serveDiscovery(t, offer, http.MethodGet, DiscoveryPath+"?user-identifier=person%40corp.example&model-family="+family)
		if recorder.Code != http.StatusOK || recorder.Header().Get("Content-Type") != "application/json" {
			t.Fatalf("%s: status %d, content type %q", family, recorder.Code, recorder.Header().Get("Content-Type"))
		}
		var body map[string]any
		if err := json.Unmarshal(recorder.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		want := map[string]any{"Servers": []any{map[string]any{"Version": version, "BaseURL": "https://devices.example.test/mdm/v1/account-driven/enrol"}}}
		if !reflect.DeepEqual(body, want) {
			t.Fatalf("%s: document %v, want %v", family, body, want)
		}
		if raw := recorder.Body.String(); strings.Contains(raw, "person") || strings.Contains(raw, "corp.example") {
			t.Fatalf("%s: the user identifier was echoed", family)
		}
	}
}

func TestDiscoveryOffersOnlyConfiguredFamilies(t *testing.T) {
	t.Parallel()
	offer := fixedOffer(Offer{IPhone: ModeBYOD})
	for _, family := range []string{"Mac", "iPad", "AppleTV", "RealityDevice", "Watch", "iphone", ""} {
		if recorder := serveDiscovery(t, offer, http.MethodGet, DiscoveryPath+"?model-family="+family); recorder.Code != http.StatusNotFound || recorder.Body.Len() != 0 {
			t.Errorf("model-family %q: status %d, body %q; want a bare 404", family, recorder.Code, recorder.Body.String())
		}
	}
	if recorder := serveDiscovery(t, fixedOffer(Offer{}), http.MethodGet, DiscoveryPath+"?model-family=iPhone"); recorder.Code != http.StatusNotFound {
		t.Errorf("nothing offered: status %d, want 404", recorder.Code)
	}
}

// A static redirect from the organisation's domain drops the query, so a
// request without model-family is answered only when the answer cannot depend
// on the family.
func TestDiscoveryWithoutModelFamilyNeverGuessesBetweenModes(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name    string
		offer   Offer
		version string
	}{
		{name: "one family", offer: Offer{IPad: ModeBYOD}, version: "mdm-byod"},
		{name: "families agree", offer: Offer{Mac: ModeADDE, IPhone: ModeADDE}, version: "mdm-adde"},
		{name: "families disagree", offer: Offer{Mac: ModeADDE, IPhone: ModeBYOD}},
		{name: "nothing offered", offer: Offer{}},
	} {
		recorder := serveDiscovery(t, fixedOffer(tc.offer), http.MethodGet, DiscoveryPath+"?user-identifier=person%40corp.example")
		if tc.version == "" {
			if recorder.Code != http.StatusNotFound {
				t.Errorf("%s: status %d, want 404", tc.name, recorder.Code)
			}
			continue
		}
		if recorder.Code != http.StatusOK || !strings.Contains(recorder.Body.String(), `"Version":"`+tc.version+`"`) {
			t.Errorf("%s: status %d, body %s; want %s", tc.name, recorder.Code, recorder.Body.String(), tc.version)
		}
	}
}

func TestDiscoveryRefusesAmbiguousQueriesAndOtherMethods(t *testing.T) {
	t.Parallel()
	offer := fixedOffer(Offer{Mac: ModeBYOD, IPhone: ModeBYOD, IPad: ModeBYOD})
	for _, target := range []string{
		DiscoveryPath + "?model-family=iPhone&model-family=Mac",
		DiscoveryPath + "?user-identifier=a%40corp.example&user-identifier=b%40corp.example&model-family=iPhone",
		DiscoveryPath + "?model-family=%zz",
		DiscoveryPath + "?model-family=iPhone;user-identifier=a",
	} {
		if recorder := serveDiscovery(t, offer, http.MethodGet, target); recorder.Code != http.StatusBadRequest || recorder.Body.Len() != 0 {
			t.Errorf("%s: status %d, want a bare 400", target, recorder.Code)
		}
	}
	for _, method := range []string{http.MethodHead, http.MethodPost, http.MethodPut, http.MethodDelete} {
		recorder := serveDiscovery(t, offer, method, DiscoveryPath+"?model-family=iPhone")
		if recorder.Code != http.StatusMethodNotAllowed || recorder.Header().Get("Allow") != http.MethodGet {
			t.Errorf("%s: status %d, Allow %q", method, recorder.Code, recorder.Header().Get("Allow"))
		}
	}
}

func TestDiscoveryUnavailableOfferIsNeverAnOffer(t *testing.T) {
	t.Parallel()
	failing := func(context.Context) (Offer, error) { return Offer{}, errors.New("settings unreadable") }
	if recorder := serveDiscovery(t, failing, http.MethodGet, DiscoveryPath+"?model-family=iPhone"); recorder.Code != http.StatusServiceUnavailable || recorder.Body.Len() != 0 {
		t.Errorf("unreadable offer: status %d, want a bare 503", recorder.Code)
	}
	for _, offer := range []Offer{{IPhone: "byod"}, {Mac: "OTA", IPhone: ModeBYOD}} {
		if recorder := serveDiscovery(t, fixedOffer(offer), http.MethodGet, DiscoveryPath+"?model-family=iPhone"); recorder.Code != http.StatusServiceUnavailable {
			t.Errorf("offer %+v: status %d, want 503", offer, recorder.Code)
		}
	}
}

// The enrolment URL comes from configuration alone.
func TestDiscoveryOriginIsConfiguredNotRequested(t *testing.T) {
	t.Parallel()
	for _, origin := range []string{"", "http://devices.example.test", "https://", "https://user@devices.example.test",
		"https://devices.example.test/mdm", "https://devices.example.test?x=1", "https://devices.example.test/?", "https://devices.example.test#top", "devices.example.test"} {
		if _, err := NewDiscoveryHandler(origin, fixedOffer(Offer{IPhone: ModeBYOD})); err == nil {
			t.Errorf("origin %q accepted", origin)
		}
	}
	if _, err := NewDiscoveryHandler(testOrigin, nil); err == nil {
		t.Error("nil offer source accepted")
	}
	for origin, want := range map[string]string{
		"https://devices.example.test/":     "https://devices.example.test/mdm/v1/account-driven/enrol",
		"https://devices.example.test:8443": "https://devices.example.test:8443/mdm/v1/account-driven/enrol",
	} {
		handler, err := NewDiscoveryHandler(origin, fixedOffer(Offer{IPhone: ModeBYOD}))
		if err != nil {
			t.Fatalf("origin %q: %v", origin, err)
		}
		recorder := httptest.NewRecorder()
		request := httptest.NewRequest(http.MethodGet, "https://attacker.example.test"+DiscoveryPath+"?model-family=iPhone", nil)
		request.Host = "attacker.example.test"
		handler.ServeHTTP(recorder, request)
		if recorder.Code != http.StatusOK || !strings.Contains(recorder.Body.String(), `"BaseURL":"`+want+`"`) || strings.Contains(recorder.Body.String(), "attacker") {
			t.Errorf("origin %q: body %s, want BaseURL %s", origin, recorder.Body.String(), want)
		}
	}
}

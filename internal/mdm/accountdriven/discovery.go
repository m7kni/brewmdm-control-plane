// Package accountdriven serves Apple enrolment through a Managed Apple Account.
package accountdriven

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
)

// Device-facing paths. Devices store the enrolment URL they discover, so a
// rename after release needs a migration.
const (
	// DiscoveryPath is Apple's well-known service discovery resource.
	DiscoveryPath = "/.well-known/com.apple.remotemanagement"
	// EnrollmentPath is the BaseURL every discovery document names: the
	// device posts its signed request here, before and after authenticating.
	EnrollmentPath = "/mdm/v1/account-driven/enrol"
	// AuthenticationPath is the apple-as-web URL of the 401 challenge.
	AuthenticationPath = "/mdm/v1/account-driven/authenticate"
	// EmployeeCallbackPath is where the identity provider returns the person.
	EmployeeCallbackPath = "/mdm/v1/account-driven/employee/callback"
)

// Mode is the enrolment an offer makes, spelled as Apple's EnrollmentMode
// profile value.
type Mode string

const (
	// ModeBYOD is account-driven User Enrollment, for personally owned devices.
	ModeBYOD Mode = "BYOD"
	// ModeADDE is account-driven Device Enrollment, for organisation-owned
	// devices that cannot use Automated Device Enrollment.
	ModeADDE Mode = "ADDE"
)

// Version is the discovery document's Version value for the mode.
func (mode Mode) Version() (string, bool) {
	switch mode {
	case ModeBYOD:
		return "mdm-byod", true
	case ModeADDE:
		return "mdm-adde", true
	}
	return "", false
}

// Family is a model-family value a device sends with its discovery request.
// Apple also defines AppleTV, RealityDevice and Watch; none is offered.
type Family string

const (
	FamilyMac    Family = "Mac"
	FamilyIPhone Family = "iPhone"
	FamilyIPad   Family = "iPad"
)

// Offer is the mode each model family is offered. An empty Mode means the
// family is not offered: there is no inferred default.
type Offer struct {
	Mac    Mode
	IPhone Mode
	IPad   Mode
}

func (offer Offer) modes() []Mode { return []Mode{offer.Mac, offer.IPhone, offer.IPad} }

// valid reports whether every family is offered a known mode or nothing.
func (offer Offer) valid() bool {
	for _, mode := range offer.modes() {
		if _, ok := mode.Version(); mode != "" && !ok {
			return false
		}
	}
	return true
}

// Select picks the mode for one discovery request. With a model family it is
// that family's mode. Without one it is the mode every offered family shares:
// a static redirect from an organisation's web server drops Apple's query
// parameters, and families offered different modes must never be guessed
// between. Nothing offered selects nothing.
func (offer Offer) Select(family string, present bool) (Mode, bool) {
	if present {
		var mode Mode
		switch Family(family) {
		case FamilyMac:
			mode = offer.Mac
		case FamilyIPhone:
			mode = offer.IPhone
		case FamilyIPad:
			mode = offer.IPad
		}
		_, ok := mode.Version()
		return mode, ok
	}
	var shared Mode
	for _, mode := range offer.modes() {
		switch {
		case mode == "":
		case shared == "":
			shared = mode
		case mode != shared:
			return "", false
		}
	}
	_, ok := shared.Version()
	return shared, ok
}

// OfferSource reads the current offer. The handler reads it on every request,
// so a Settings change applies to the next discovery.
type OfferSource func(context.Context) (Offer, error)

var errInvalidOrigin = errors.New("account-driven discovery needs an https origin with no path, query, fragment or credentials")

// DiscoveryHandler serves GET DiscoveryPath. The enrolment URL comes from the
// configured device origin, never from the request's Host header, and the
// user-identifier query value is read by no one: it is not authentication,
// and it is never echoed, logged or stored.
type DiscoveryHandler struct {
	baseURL string
	offer   OfferSource
}

// NewDiscoveryHandler is static composition. origin is the device-facing
// https origin the enrolment route is served on.
func NewDiscoveryHandler(origin string, offer OfferSource) (*DiscoveryHandler, error) {
	if offer == nil {
		return nil, errors.New("account-driven discovery needs an offer source")
	}
	base, err := enrolmentURL(origin)
	if err != nil {
		return nil, err
	}
	return &DiscoveryHandler{baseURL: base, offer: offer}, nil
}

func enrolmentURL(origin string) (string, error) {
	parsed, err := url.Parse(origin)
	if err != nil || parsed.Scheme != "https" || parsed.Opaque != "" || parsed.User != nil || parsed.Hostname() == "" ||
		(parsed.Path != "" && parsed.Path != "/") || parsed.RawPath != "" || parsed.RawQuery != "" || parsed.ForceQuery || parsed.Fragment != "" {
		return "", errInvalidOrigin
	}
	return (&url.URL{Scheme: "https", Host: parsed.Host, Path: EnrollmentPath}).String(), nil
}

// document is Apple's discovery response: exactly one server entry.
type document struct {
	Servers []server `json:"Servers"`
}

type server struct {
	Version string `json:"Version"`
	BaseURL string `json:"BaseURL"`
}

func (h *DiscoveryHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	query, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil || len(query["user-identifier"]) > 1 || len(query["model-family"]) > 1 {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	families, present := query["model-family"]
	family := ""
	if present {
		family = families[0]
	}
	offer, err := h.offer(r.Context())
	if err != nil || !offer.valid() {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	mode, ok := offer.Select(family, present)
	if !ok {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	version, _ := mode.Version()
	body, err := json.Marshal(document{Servers: []server{{Version: version, BaseURL: h.baseURL}}})
	if err != nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body)
}

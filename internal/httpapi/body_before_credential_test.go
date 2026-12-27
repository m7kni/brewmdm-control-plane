package httpapi

import (
	"encoding/base64"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"runtime"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"

	"github.com/m7kni/brewmdm-control-plane/internal/authz"

	"github.com/m7kni/brewmdm-protocol/go/browserauth"
)

// firstRead records whether a handler asked for any of the body.
type firstRead struct{ read bool }

func (body *firstRead) Read([]byte) (int, error) { body.read = true; return 0, io.EOF }
func (*firstRead) Close() error                  { return nil }

// credentialProbe is what one route did with requests that carry a credential
// of the right shape which nothing has checked.
type credentialProbe struct {
	// readFirst: some request had its body read before a dependency was asked.
	readFirst bool
	// reached: some request got past the header checks to a dependency.
	reached bool
	// refused: some request was answered 401 with its body unread.
	refused bool
	// other names a call to a dependency that is not a credential check, made
	// before any read.
	other string
}

var routeParameter = regexp.MustCompile(`\{[^}]*\}`)

// probeTarget fills each path parameter with a value its handler accepts.
func probeTarget(pattern string) string {
	return "https://manifest.example.test" + routeParameter.ReplaceAllStringFunc(pattern, func(name string) string {
		if strings.HasSuffix(name, "Revision}") || name == "{epoch}" {
			return "1"
		}
		return "11111111-1111-4111-8111-111111111111"
	})
}

// credentialChecks are the calls that establish who sent a request. Each is
// handed the credential the request presented. A dependency call by any other
// name, made before the body is read, fails the route-wide test.
var credentialChecks = map[string]bool{
	// Browser and report sessions.
	"AuthorizeSession": true, "AuthorizeReportRequest": true, "PairedGeneralSession": true, "AuthorizeRuntimePolicySession": true,
	// Device and agent credentials, and the log stream's session token.
	"Authorize": true, "AdmitAgent": true, "AdmitGrantedAgent": true, "AdmitOperation": true, "Resolve": true,
	// The enrolment portal and the companion app hand the presented session to
	// the call that does the work, which checks it first.
	"IssueProfile": true, "IssueAgentSetup": true, "SignOut": true, "ReadNotice": true,
}

var selectorCall = regexp.MustCompile(`\.(\w+)\(`)

// dependencyCall is called while a panic unwinds. It reports whether the
// dependency that panicked was asked for a credential check, and if not, where
// it was called from. A placeholder built by reflection leaves no method name
// on the stack, so the name is also read from the calling line.
func dependencyCall() (credential bool, site string) {
	var counters [64]uintptr
	frames := runtime.CallersFrames(counters[:runtime.Callers(1, counters[:])])
	panicked := false
	for {
		frame, more := frames.Next()
		switch {
		case frame.Function == "runtime.gopanic":
			panicked = true
		case panicked && strings.Contains(frame.Function, "brewmdm-control-plane/"):
			if credentialChecks[frame.Function[strings.LastIndexByte(frame.Function, '.')+1:]] {
				return true, ""
			}
			// The first frame in this module holds the call; a concrete store
			// panics further in, below a frame that names the method.
			if site == "" {
				source, err := os.ReadFile(frame.File)
				if err != nil {
					return false, err.Error()
				}
				line := strings.Split(string(source), "\n")[frame.Line-1]
				for _, call := range selectorCall.FindAllStringSubmatch(line, -1) {
					if credentialChecks[call[1]] {
						return true, ""
					}
				}
				site = strings.TrimSpace(line)
			}
		}
		if !more {
			return false, site
		}
	}
}

// probeCredentialOrder sends a route every combination of the headers its
// handlers check. Each dependency of the populated router panics when called,
// so the first call before any read has to be the credential check.
func probeCredentialOrder(handler http.Handler, method, pattern string) credentialProbe {
	encoded := func(size uint64) string { return base64.RawURLEncoding.EncodeToString(make([]byte, size)) }
	session := encoded(browserauth.BrowserAuthGeneralSessionTokenBytes)
	// The two values must differ, so the second does not decode to zeros.
	csrf := "A" + strings.Repeat("Q", len(encoded(browserauth.BrowserAuthGeneralSessionCsrfTokenBytes))-2) + "A"
	browser := map[string]string{
		"Cookie":       "__Host-brewmdm-session=" + session + "; __Host-brewmdm-csrf=" + csrf,
		"X-CSRF-Token": csrf, "Origin": "https://manifest.example.test", "Sec-Fetch-Site": "same-origin", "Sec-Fetch-Mode": "cors",
	}
	// The same page with nobody signed in.
	stranger := map[string]string{"Origin": browser["Origin"], "Sec-Fetch-Site": "same-origin", "Sec-Fetch-Mode": "cors"}
	bearer := map[string]string{"Authorization": "Bearer " + encoded(32)}

	var probe credentialProbe
	attempt := func(length int64, sets ...map[string]string) {
		body := &firstRead{}
		request := httptest.NewRequest(method, probeTarget(pattern), nil)
		request.ContentLength = length
		if length == 0 {
			request.Body = http.NoBody
		} else {
			request.Body = body
		}
		if length < 0 {
			request.TransferEncoding = []string{"chunked"}
		}
		for _, set := range sets {
			for name, value := range set {
				if value != "" {
					request.Header.Set(name, value)
				}
			}
		}
		response := httptest.NewRecorder()
		called := func() (called bool) {
			defer func() {
				if called = recover() != nil; called && !body.read {
					if credential, site := dependencyCall(); !credential {
						probe.other = site
					}
				}
			}()
			handler.ServeHTTP(response, request)
			return false
		}()
		probe.readFirst = probe.readFirst || body.read
		probe.reached = probe.reached || !body.read && called
		probe.refused = probe.refused || !body.read && response.Code == http.StatusUnauthorized
	}
	for _, contentType := range []string{"application/json", "", "multipart/form-data; boundary=x", "application/octet-stream", "application/x-www-form-urlencoded", "application/scim+json"} {
		for _, encoding := range []string{"", "gzip"} {
			for _, key := range []string{"", "11111111-1111-4111-8111-111111111111"} {
				headers := map[string]string{"Content-Type": contentType, "Content-Encoding": encoding, "Idempotency-Key": key}
				for _, length := range []int64{100, 0, -1} {
					for _, caller := range []map[string]string{browser, stranger, bearer} {
						attempt(length, headers, caller)
					}
				}
			}
		}
	}
	return probe
}

// unprobedRoutes are not mounted by the serving composition.
var unprobedRoutes = map[string]string{
	"POST /api/v1/development/session":               "the development sign-in, absent from every serving build",
	"PUT /api/v1/access/users/{userId}/display-name": "retired where the identity provider owns names",
}

// refusedInside are the routes whose token service looks the credential up
// itself and answers a refusal, so the probe sees only the 401.
var refusedInside = map[string]bool{
	"POST /api/v1/fleet-config/apply": true,
	"POST /api/v1/mcp":                true,
	"POST /scim/v2/Groups":            true,
	"PATCH /scim/v2/Groups/{id}":      true,
	"PUT /scim/v2/Groups/{id}":        true,
	"DELETE /scim/v2/Groups/{id}":     true,
	"POST /scim/v2/Users":             true,
	"PATCH /scim/v2/Users/{id}":       true,
	"PUT /scim/v2/Users/{id}":         true,
	"DELETE /scim/v2/Users/{id}":      true,
}

// publicBodyRoutes are the mounted routes that publicBodies covers. A prefix
// there would otherwise admit a new route that nobody has looked at.
var publicBodyRoutes = map[string]bool{
	"POST /agent/v1/authentication/challenges":                 true,
	"POST /agent/v1/authentication/session":                    true,
	"POST /agent/v1/device-key-rotation/challenges":            true,
	"POST /agent/v1/device-key-rotation/complete":              true,
	"POST /agent/v1/enrollment/challenges":                     true,
	"POST /agent/v1/enrollment/claims":                         true,
	"POST /agent/v1/enrollment/complete":                       true,
	"POST /agent/v1/enrollment/reader-selection":               true,
	"POST /agent/v1/homebrew-mirror-artefact-admission-grants": true,
	"POST /agent/v1/homebrew-mirror-artefact-admissions":       true,
	"POST /agent/v1/homebrew-mirror-artefact-offers":           true,
	"POST /api/v1/agent/endpoint-secrets":                      true,
	"POST /api/v1/fleet-config/git-webhook":                    true,
	"POST /api/v1/homebrew-mirror-materialisation-jobs/claim":  true,
	"POST /api/v1/homebrew-mirror-materialisations":            true,
	"POST /api/v1/homebrew-mirror-pins":                        true,
	"POST /api/v1/session/logout":                              true,
	"POST /api/v1/session/refresh":                             true,
	"POST /api/v1/session/step-up/end":                         true,
	"POST /api/v1/user-enrolment/link-profile":                 true,
	"POST /app/v1/session":                                     true,
	"POST /mdm/v1/account-driven/enrol":                        true,
	"POST /mdm/v1/acme/account/{acmeId}":                       true,
	"POST /mdm/v1/acme/account/{acmeId}/orders":                true,
	"POST /mdm/v1/acme/authz/{acmeId}":                         true,
	"POST /mdm/v1/acme/cert/{acmeId}":                          true,
	"POST /mdm/v1/acme/chall/{acmeId}":                         true,
	"POST /mdm/v1/acme/new-account":                            true,
	"POST /mdm/v1/acme/new-order":                              true,
	"POST /mdm/v1/acme/order/{acmeId}":                         true,
	"POST /mdm/v1/acme/order/{acmeId}/finalize":                true,
	"POST /mdm/v1/ade/enroll":                                  true,
	"POST /mdm/v1/scep":                                        true,
	"POST /mdm/v1/service-ca/acme/account/{acmeId}":            true,
	"POST /mdm/v1/service-ca/acme/account/{acmeId}/orders":     true,
	"POST /mdm/v1/service-ca/acme/authz/{acmeId}":              true,
	"POST /mdm/v1/service-ca/acme/cert/{acmeId}":               true,
	"POST /mdm/v1/service-ca/acme/chall/{acmeId}":              true,
	"POST /mdm/v1/service-ca/acme/new-account":                 true,
	"POST /mdm/v1/service-ca/acme/new-order":                   true,
	"POST /mdm/v1/service-ca/acme/order/{acmeId}":              true,
	"POST /mdm/v1/service-ca/acme/order/{acmeId}/finalize":     true,
	"POST /mdm/v1/service-ca/scep":                             true,
	"POST /mdm/v1/watch/enrol":                                 true,
	"PUT /mdm/v1/checkin":                                      true,
	"PUT /mdm/v1/connect":                                      true,
}

// credentialProblem says what is wrong with a probed route, or nothing. A 401
// alone proves little: a handler can refuse a missing header with one and read
// the body when the header is there. It counts on a console route, where
// sessionBodyGate checks the session at the first read, and on a listed route.
func credentialProblem(key string, probe credentialProbe) string {
	switch {
	case probe.readFirst:
		return key + " reads its body before its credential check"
	case probe.other != "":
		return key + " calls a dependency other than its credential check first: " + probe.other
	case !probe.reached && (!probe.refused || !consoleSessionRoute(routeAuthorityManifest[key].kind) && !refusedInside[key]):
		return key + " never reached its credential check, so this test proves nothing about it"
	}
	return ""
}

// TestNoRouteReadsItsBodyBeforeItsCredential fails when a route reads a request
// body before it has checked who sent it. Such a route lets a stranger hold a
// read for as long as the length they declare earns. Check the credential
// first, or, where the check needs the body, add the route to publicBodies and
// to publicBodyRoutes.
func TestNoRouteReadsItsBodyBeforeItsCredential(t *testing.T) {
	t.Parallel()
	// Production composes the device group boundary, so it is composed here:
	// once over a person it limits, whose named targets are all theirs, and
	// once over a person it does not, who reaches every handler.
	probeID := "11111111-1111-4111-8111-111111111111"
	scoped := func(restricted bool) http.Handler {
		config := oidcOnlyManifestConfig(t)
		config.DeviceGroupScopes = &deviceGroupScopeFake{restricted: restricted, inScope: map[string]bool{probeID: true}}
		return composeFullManifestRouter(t, config)
	}
	probed, public := map[string]bool{}, map[string]bool{}
	var problems []string
	for index, handler := range []http.Handler{
		scoped(true),
		scoped(false),
		// Mounted by their own listener or feature.
		hostedRouter(t, &hostedRouteService{}),
		privateAgentNoticeRouter(t, &agentNoticeFake{}),
	} {
		registered, err := inspectMountedRoutes(handler.(chi.Routes))
		if err != nil {
			t.Fatal(err)
		}
		for _, route := range registered {
			// Both production compositions are probed. The separate ones add
			// only the routes production did not mount, over their own fakes.
			if route.method == http.MethodGet || route.method == http.MethodHead || index >= 2 && probed[route.key] {
				continue
			}
			probed[route.key] = true
			method := route.method
			if method == "ANY" {
				method = http.MethodPost
			}
			if _, listed := publicBodyFor(httptest.NewRequest(method, probeTarget(route.pattern), nil), publicBodies()); listed {
				public[route.key] = true
				continue
			}
			if problem := credentialProblem(route.key, probeCredentialOrder(handler, method, route.pattern)); problem != "" {
				problems = append(problems, problem)
			}
		}
	}
	for key := range public {
		if !publicBodyRoutes[key] {
			problems = append(problems, key+" may read its body before its credential check, but is not in publicBodyRoutes")
		}
	}
	for key := range publicBodyRoutes {
		if !public[key] {
			problems = append(problems, key+" is in publicBodyRoutes, but publicBodies does not cover it")
		}
	}
	for key := range refusedInside {
		if !probed[key] {
			problems = append(problems, key+" is in refusedInside but is not mounted")
		}
	}
	for key := range routeAuthorityManifest {
		method, _, _ := strings.Cut(key, " ")
		if method != http.MethodGet && method != http.MethodHead && !probed[key] && unprobedRoutes[key] == "" {
			problems = append(problems, key+" is in the manifest but this test did not probe it")
		}
	}
	if len(problems) > 0 {
		sort.Strings(problems)
		problems = slices.Compact(problems)
		t.Fatalf("%d of %d routes:\n%s", len(problems), len(probed), strings.Join(problems, "\n"))
	}
}

// The probe behind the route-wide test tells a credential check from any other
// call made before the body is read.
func TestCredentialProbeRefusesAnotherDependencyFirst(t *testing.T) {
	t.Parallel()
	sessions := struct{ OwnerEnrollmentSessions }{}
	catalogue := struct{ UserEnrolmentService }{}
	for name, test := range map[string]struct {
		first func(*http.Request)
		other bool
	}{
		"credential check": {first: func(r *http.Request) {
			_, _ = sessions.AuthorizeSession(r.Context(), nil, nil, authz.GeneralSession)
		}},
		"another dependency": {other: true, first: func(r *http.Request) {
			_, _ = catalogue.OpenAgentPackage(r.Context(), "")
		}},
	} {
		probe := probeCredentialOrder(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
			test.first(r)
			_, _ = io.ReadAll(r.Body)
		}), http.MethodPost, "/api/v1/example")
		if probe.readFirst || !probe.reached || (probe.other != "") != test.other {
			t.Errorf("%s: read first %t, reached %t, other call %q", name, probe.readFirst, probe.reached, probe.other)
		}
	}
}

// A new public route that refuses a request without its own header, and reads
// the body of one that has it, is not taken for a route that checks first.
func TestCredentialProbeDoesNotTrustARefusal(t *testing.T) {
	t.Parallel()
	const key = "POST /api/v1/example-webhook"
	probe := probeCredentialOrder(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.Header.Get("X-Example-Signature") == "" {
			writer.WriteHeader(http.StatusUnauthorized)
			return
		}
		_, _ = io.ReadAll(request.Body)
	}), http.MethodPost, "/api/v1/example-webhook")
	if credentialProblem(key, probe) == "" {
		t.Fatalf("an unlisted public route passed: %+v", probe)
	}
}

package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"net/url"
	"strings"
	"unicode/utf8"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/advisory"
	"github.com/m7kni/brewmdm-control-plane/internal/apitoken"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
)

type AdvisoryReads interface {
	Overview(context.Context, auth.Session) (advisory.Overview, error)
	PackageFindings(context.Context, auth.Session) (advisory.PackageFindingPage, error)
	FindingTransitions(context.Context, auth.Session, advisory.FindingTransitionQuery) (advisory.FindingTransitionPage, error)
	OpenFindingTrend(context.Context, auth.Session) (advisory.FindingTrend, error)
}

type AdvisoryRiskAcceptor interface {
	AcceptRisk(context.Context, auth.Session, advisory.RiskAcceptance) (string, error)
}

type AdvisoryRoutesConfig struct {
	Sessions       OwnerEnrollmentSessions
	Reads          AdvisoryReads
	Risk           AdvisoryRiskAcceptor
	ExpectedOrigin string
	ResponseBytes  uint64
}

// MountAdvisoryRoutes keeps the public read route independently mountable so
// router.go remains the integration-owned seam.
func MountAdvisoryRoutes(router chi.Router, config AdvisoryRoutesConfig) error {
	if router == nil || config.Sessions == nil || config.Reads == nil || !validHTTPSOrigin(config.ExpectedOrigin) || config.ResponseBytes == 0 || config.ResponseBytes >= uint64(math.MaxInt64) {
		return errors.New("complete advisory route dependencies are required")
	}
	routes := advisoryRoutes{config: config, browser: ownerEnrollmentRoutes{sessions: config.Sessions, expectedOrigin: config.ExpectedOrigin}}
	router.Method(http.MethodGet, "/api/v1/vulnerabilities", agentOperation{authz.VulnerabilitiesRead, routes.overview})
	router.Method(http.MethodGet, "/api/v1/vulnerabilities/packages", readScoped(apitoken.VulnerabilitiesRead, routes.packages, routes.packagesScoped))
	router.Method(http.MethodGet, "/api/v1/vulnerabilities/changes", agentOperation{authz.VulnerabilitiesRead, routes.changes})
	router.Method(http.MethodGet, "/api/v1/vulnerabilities/trend", readScoped(apitoken.VulnerabilitiesRead, routes.trend, routes.trendScoped))
	if config.Risk != nil {
		router.Method(http.MethodPost, advisoryRiskPath, agentOperation{authz.IdentityManage, routes.acceptRisk})
	}
	return nil
}

func (routes advisoryRoutes) trend(writer http.ResponseWriter, request *http.Request) {
	routes.read(writer, request, func(ctx context.Context, session auth.Session) (any, error) {
		return routes.config.Reads.OpenFindingTrend(ctx, session)
	})
}

type advisoryRoutes struct {
	config  AdvisoryRoutesConfig
	browser ownerEnrollmentRoutes
}

func (routes advisoryRoutes) overview(writer http.ResponseWriter, request *http.Request) {
	routes.read(writer, request, func(ctx context.Context, session auth.Session) (any, error) {
		return routes.config.Reads.Overview(ctx, session)
	})
}

func (routes advisoryRoutes) packages(writer http.ResponseWriter, request *http.Request) {
	routes.read(writer, request, func(ctx context.Context, session auth.Session) (any, error) {
		return routes.config.Reads.PackageFindings(ctx, session)
	})
}

func (routes advisoryRoutes) changes(writer http.ResponseWriter, request *http.Request) {
	query, err := url.ParseQuery(request.URL.RawQuery)
	if err != nil || len(query) == 0 {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	for key, values := range query {
		if (key != "q" && key != "state") || len(values) != 1 {
			writeFailure(writer, FailureSet{Schema: errInvalidRequest})
			return
		}
	}
	state := query.Get("state")
	search := strings.TrimSpace(query.Get("q"))
	if (state != "detected" && state != "resolved") || !utf8.ValidString(search) || utf8.RuneCountInString(search) > 200 {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	routes.readWithQuery(writer, request, func(ctx context.Context, session auth.Session) (any, error) {
		return routes.config.Reads.FindingTransitions(ctx, session, advisory.FindingTransitionQuery{Search: search, State: state})
	})
}

func (routes advisoryRoutes) read(writer http.ResponseWriter, request *http.Request, load func(context.Context, auth.Session) (any, error)) {
	if request.URL.RawQuery != "" {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	routes.readWithQuery(writer, request, load)
}

func (routes advisoryRoutes) readWithQuery(writer http.ResponseWriter, request *http.Request, load func(context.Context, auth.Session) (any, error)) {
	if !ownerTransportHeader(request, "Sec-Fetch-Site", "same-origin") || !ownerTransportHeader(request, "Sec-Fetch-Mode", "cors") || headerPresent(request, "Content-Type") || headerPresent(request, "Content-Encoding") || headerPresent(request, "Idempotency-Key") {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	origins := request.Header.Values("Origin")
	if len(origins) > 1 || len(origins) == 1 && origins[0] != routes.config.ExpectedOrigin {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := routes.browser.authorizeRequest(writer, request)
	if !ok {
		return
	}
	result, err := load(request.Context(), session)
	if err != nil {
		if errors.Is(err, advisory.ErrForbidden) {
			writeFailure(writer, FailureSet{Authorization: err})
		} else {
			writeFailure(writer, FailureSet{Dependency: err})
		}
		return
	}
	var encoded bytes.Buffer
	encoder := json.NewEncoder(&encoded)
	encoder.SetEscapeHTML(false)
	encodeErr := encoder.Encode(result)
	responseBytes := uint64(encoded.Len()) // #nosec G115 -- bytes.Buffer length is non-negative and bounded by MaxInt.
	if encodeErr != nil || responseBytes > routes.config.ResponseBytes {
		writeFailure(writer, FailureSet{Dependency: advisory.ErrUnavailable})
		return
	}
	writer.Header().Set("Cache-Control", "no-store")
	writer.Header().Set("Content-Type", "application/json")
	writer.WriteHeader(http.StatusOK)
	_, _ = writer.Write(encoded.Bytes())
}

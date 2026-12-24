package httpapi

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"net/url"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/versionlock"
)

type VersionLockVisibilityReads interface {
	Manifests(context.Context, auth.Session) ([]versionlock.ManifestVisibility, error)
	Assignments(context.Context, auth.Session) ([]versionlock.AssignmentVisibility, error)
	Drift(context.Context, auth.Session) ([]versionlock.DriftVisibility, error)
	GroupLocks(context.Context, auth.Session) ([]versionlock.GroupLockVisibility, error)
}

type VersionLockRoutesConfig struct {
	Sessions         OwnerEnrollmentSessions
	Reads            VersionLockVisibilityReads
	CompareManifests func(context.Context, auth.Session, string, string) ([]versionlock.ManifestComparison, error)
	Author           VersionLockAuthor
	GroupLocks       VersionLockGroupLocks
	ExpectedOrigin   string
	ResponseBytes    uint64
}

func MountVersionLockRoutes(router chi.Router, config VersionLockRoutesConfig) error {
	if router == nil || config.Sessions == nil || config.Reads == nil || !validHTTPSOrigin(config.ExpectedOrigin) || config.ResponseBytes == 0 || config.ResponseBytes >= uint64(math.MaxInt64) {
		return errors.New("complete version-lock visibility route dependencies are required")
	}
	routes := versionLockRoutes{config: config, browser: ownerEnrollmentRoutes{sessions: config.Sessions, expectedOrigin: config.ExpectedOrigin}}
	router.Method(http.MethodGet, "/api/v1/version-locks", agentOperation{authz.FleetRead, func(writer http.ResponseWriter, request *http.Request) {
		if request.URL.RawQuery == "" && !request.URL.ForceQuery {
			routes.manifests(writer, request)
			return
		}
		routes.compare(writer, request)
	}})
	router.Method(http.MethodGet, "/api/v1/version-locks/assignments", agentOperation{authz.FleetRead, routes.assignments})
	router.Method(http.MethodGet, "/api/v1/version-locks/drift", agentOperation{authz.FleetRead, routes.drift})
	router.Method(http.MethodGet, "/api/v1/version-locks/group-locks", agentOperation{authz.FleetRead, routes.groupLocks})
	if config.Author != nil {
		router.Post(versionLockAuthorPath, routes.author)
	}
	if config.GroupLocks != nil {
		router.Method(http.MethodPut, versionLockGroupLockPath, agentOperation{authz.PolicyActivate, routes.setGroupLock})
	}
	return nil
}

type versionLockRoutes struct {
	config  VersionLockRoutesConfig
	browser ownerEnrollmentRoutes
}

func (routes versionLockRoutes) compare(writer http.ResponseWriter, request *http.Request) {
	query := request.URL.RawQuery
	// The complete query consists of the two names and two canonical hex digests.
	if routes.config.CompareManifests == nil || len(query) != len("from=&to=")+2*sha256.Size*2 {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	values, err := url.ParseQuery(query)
	if err != nil || len(values) != 2 || !validCompareSelector(values["from"]) || !validCompareSelector(values["to"]) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	// This is a read, not activity that should renew the browser's idle timer.
	// The normal session expiry checks (including shortened lifetimes) still apply.
	request = request.WithContext(auth.WithoutSessionRenewal(request.Context()))
	routes.readVisibility(writer, request, func(ctx context.Context, session auth.Session) (any, error) {
		return routes.config.CompareManifests(ctx, session, values.Get("from"), values.Get("to"))
	})
}

func validCompareSelector(values []string) bool {
	if len(values) != 1 || len(values[0]) != sha256.Size*2 {
		return false
	}
	decoded, err := hex.DecodeString(values[0])
	return err == nil && hex.EncodeToString(decoded) == values[0]
}

func (routes versionLockRoutes) manifests(writer http.ResponseWriter, request *http.Request) {
	routes.read(writer, request, func(ctx context.Context, session auth.Session) (any, error) {
		return routes.config.Reads.Manifests(ctx, session)
	})
}

func (routes versionLockRoutes) assignments(writer http.ResponseWriter, request *http.Request) {
	routes.read(writer, request, func(ctx context.Context, session auth.Session) (any, error) {
		return routes.config.Reads.Assignments(ctx, session)
	})
}

func (routes versionLockRoutes) drift(writer http.ResponseWriter, request *http.Request) {
	routes.read(writer, request, func(ctx context.Context, session auth.Session) (any, error) {
		return routes.config.Reads.Drift(ctx, session)
	})
}

func (routes versionLockRoutes) groupLocks(writer http.ResponseWriter, request *http.Request) {
	routes.read(writer, request, func(ctx context.Context, session auth.Session) (any, error) {
		return routes.config.Reads.GroupLocks(ctx, session)
	})
}

func (routes versionLockRoutes) read(writer http.ResponseWriter, request *http.Request, load func(context.Context, auth.Session) (any, error)) {
	if request == nil || request.URL.RawQuery != "" || request.URL.ForceQuery {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	routes.readVisibility(writer, request, load)
}

func (routes versionLockRoutes) readVisibility(writer http.ResponseWriter, request *http.Request, load func(context.Context, auth.Session) (any, error)) {
	if !emptyBody(request) || !ownerTransportHeader(request, "Sec-Fetch-Site", "same-origin") || !ownerTransportHeader(request, "Sec-Fetch-Mode", "cors") || headerPresent(request, "Content-Type") || headerPresent(request, "Content-Encoding") || headerPresent(request, "Idempotency-Key") {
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
	items, err := load(request.Context(), session)
	if err != nil {
		if errors.Is(err, versionlock.ErrForbidden) {
			writeFailure(writer, FailureSet{Authorization: err})
		} else {
			writeFailure(writer, FailureSet{Dependency: err})
		}
		return
	}
	var output bytes.Buffer
	encoder := json.NewEncoder(&output)
	encoder.SetEscapeHTML(false)
	if encoder.Encode(map[string]any{"items": items}) != nil || uint64(output.Len()) > routes.config.ResponseBytes { // #nosec G115 -- bytes.Buffer length is non-negative.
		writeFailure(writer, FailureSet{Dependency: versionlock.ErrUnavailable})
		return
	}
	writer.Header().Set("Cache-Control", "no-store")
	writer.Header().Set("Content-Type", "application/json")
	writer.WriteHeader(http.StatusOK)
	_, _ = writer.Write(output.Bytes())
}

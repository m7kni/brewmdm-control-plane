package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/accessread"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/policyread"
)

type WaveFivePolicyReads interface {
	Current(context.Context, auth.Session) (policyread.CurrentResponse, error)
	ListRevisions(context.Context, auth.Session, string) (policyread.RevisionPage, error)
}

type WaveFiveAccessReads interface {
	ListUsersForConsole(context.Context, auth.Session, accessread.UserQuery) (accessread.UserPage, error)
}

type waveFivePolicyConsoleReads interface {
	ListRevisionsForConsole(context.Context, auth.Session, policyread.RevisionQuery) (policyread.RevisionPage, error)
	GetRevision(context.Context, auth.Session, uint64) (policyread.PolicyRevision, error)
}

type waveFiveCustomRoleReads interface {
	ListCustomRolesForConsole(context.Context, auth.Session) (accessread.CustomRoleList, error)
}

type WaveFiveReadRoutesConfig struct {
	Sessions        OwnerEnrollmentSessions
	Policy          WaveFivePolicyReads
	Access          WaveFiveAccessReads
	ExpectedOrigin  string
	CursorUTF8Bytes uint64
	ResponseBytes   uint64
}

func MountWaveFiveReadRoutes(router chi.Router, config WaveFiveReadRoutesConfig) error {
	if router == nil || config.Sessions == nil || config.Policy == nil || config.Access == nil ||
		!validHTTPSOrigin(config.ExpectedOrigin) || config.CursorUTF8Bytes == 0 || config.ResponseBytes == 0 ||
		config.CursorUTF8Bytes >= uint64(math.MaxInt64) || config.ResponseBytes >= uint64(math.MaxInt64) {
		return errors.New("complete Wave 5 read route dependencies are required")
	}
	routes := waveFiveReadRoutes{config: config, browser: ownerEnrollmentRoutes{sessions: config.Sessions, expectedOrigin: config.ExpectedOrigin}}
	router.Method(http.MethodGet, "/api/v1/policy/revisions", agentOperation{authz.PolicyRead, routes.policyRevisions})
	router.Method(http.MethodGet, "/api/v1/policy/revisions/{revision}", agentOperation{authz.PolicyRead, routes.policyRevision})
	router.Method(http.MethodGet, "/api/v1/access/users", agentOperation{authz.AccessRead, routes.users})
	router.Method(http.MethodGet, "/api/v1/access/roles", agentOperation{authz.AccessRead, routes.customRoles})
	return nil
}

type waveFiveReadRoutes struct {
	config  WaveFiveReadRoutesConfig
	browser ownerEnrollmentRoutes
}

func (routes waveFiveReadRoutes) policyRevisions(writer http.ResponseWriter, request *http.Request) {
	query, ok := routes.policyRevisionQuery(request)
	if !ok {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := routes.authorizeGET(writer, request)
	if !ok {
		return
	}
	reads, supported := routes.config.Policy.(waveFivePolicyConsoleReads)
	if !supported {
		routes.writePolicyFailure(writer, policyread.ErrUnavailable)
		return
	}
	result, err := reads.ListRevisionsForConsole(request.Context(), session, query)
	if err != nil {
		routes.writePolicyFailure(writer, err)
		return
	}
	routes.writeBoundedJSON(writer, result)
}

func (routes waveFiveReadRoutes) policyRevision(writer http.ResponseWriter, request *http.Request) {
	if len(request.URL.Query()) != 0 {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	revision, err := strconv.ParseUint(chi.URLParam(request, "revision"), 10, 64)
	if err != nil || revision == 0 || revision > uint64(math.MaxInt64) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := routes.authorizeGET(writer, request)
	if !ok {
		return
	}
	reads, supported := routes.config.Policy.(waveFivePolicyConsoleReads)
	if !supported {
		routes.writePolicyFailure(writer, policyread.ErrUnavailable)
		return
	}
	result, readErr := reads.GetRevision(request.Context(), session, revision)
	if readErr != nil {
		routes.writePolicyFailure(writer, readErr)
		return
	}
	routes.writeBoundedJSON(writer, result)
}

func (routes waveFiveReadRoutes) users(writer http.ResponseWriter, request *http.Request) {
	query, ok := routes.userQuery(request)
	if !ok {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := routes.authorizeGET(writer, request)
	if !ok {
		return
	}
	result, err := routes.config.Access.ListUsersForConsole(request.Context(), session, query)
	if err != nil {
		routes.writeAccessFailure(writer, err)
		return
	}
	routes.writeBoundedJSON(writer, result)
}

func (routes waveFiveReadRoutes) customRoles(writer http.ResponseWriter, request *http.Request) {
	if len(request.URL.Query()) != 0 {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := routes.authorizeGET(writer, request)
	if !ok {
		return
	}
	reads, supported := routes.config.Access.(waveFiveCustomRoleReads)
	if !supported {
		routes.writeAccessFailure(writer, accessread.ErrUnavailable)
		return
	}
	result, err := reads.ListCustomRolesForConsole(request.Context(), session)
	if err != nil {
		routes.writeAccessFailure(writer, err)
		return
	}
	routes.writeBoundedJSON(writer, result)
}

func (routes waveFiveReadRoutes) authorizeGET(writer http.ResponseWriter, request *http.Request) (auth.Session, bool) {
	if !ownerTransportHeader(request, "Sec-Fetch-Site", "same-origin") || !ownerTransportHeader(request, "Sec-Fetch-Mode", "cors") ||
		headerPresent(request, "Content-Type") || headerPresent(request, "Content-Encoding") || headerPresent(request, "Idempotency-Key") {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return auth.Session{}, false
	}
	origins := request.Header.Values("Origin")
	if len(origins) > 1 || (len(origins) == 1 && origins[0] != routes.config.ExpectedOrigin) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return auth.Session{}, false
	}
	session, ok := routes.browser.authorizeRequest(writer, request)
	return session, ok
}

func (routes waveFiveReadRoutes) policyRevisionQuery(request *http.Request) (policyread.RevisionQuery, bool) {
	values, ok := routes.listQueryValues(request, "cursor", "formulaeAdmission", "casksAdmission", "search", "sort", "direction")
	if !ok || !validOptional(values["formulaeAdmission"], "open", "allowlist") || !validOptional(values["casksAdmission"], "open", "allowlist") || !validSearch(values["search"]) || !validSort(values["sort"], values["direction"], "revision", "activatedAt") {
		return policyread.RevisionQuery{}, false
	}
	return policyread.RevisionQuery{Cursor: values["cursor"], FormulaeAdmission: values["formulaeAdmission"], CasksAdmission: values["casksAdmission"], Search: values["search"], Sort: values["sort"], Direction: values["direction"]}, true
}

func (routes waveFiveReadRoutes) userQuery(request *http.Request) (accessread.UserQuery, bool) {
	values, ok := routes.listQueryValues(request, "cursor", "role", "state", "search", "sort", "direction", "directory")
	if !ok || !validOptional(values["role"], "owner", "admin", "operator", "auditor") || !validOptional(values["state"], "active", "disabled") || !validOptional(values["directory"], "active") || !validSearch(values["search"]) || !validSort(values["sort"], values["direction"], "createdAt") {
		return accessread.UserQuery{}, false
	}
	return accessread.UserQuery{Cursor: values["cursor"], Role: values["role"], State: values["state"], Search: values["search"], Sort: values["sort"], Direction: values["direction"], DirectoryOnly: values["directory"] == "active"}, true
}

func (routes waveFiveReadRoutes) listQueryValues(request *http.Request, allowed ...string) (map[string]string, bool) {
	query := request.URL.Query()
	result := make(map[string]string, len(allowed))
	known := make(map[string]struct{}, len(allowed))
	for _, name := range allowed {
		known[name] = struct{}{}
	}
	for name, values := range query {
		if _, exists := known[name]; !exists || len(values) != 1 || values[0] == "" || !utf8.ValidString(values[0]) || uint64(len([]byte(values[0]))) > routes.config.CursorUTF8Bytes {
			return nil, false
		}
		result[name] = values[0]
	}
	return result, true
}

func validOptional(value string, allowed ...string) bool {
	if value == "" {
		return true
	}
	for _, candidate := range allowed {
		if value == candidate {
			return true
		}
	}
	return false
}

func validSearch(value string) bool { return value == "" || strings.TrimSpace(value) != "" }

func validSort(sort, direction string, allowed ...string) bool {
	if (sort == "") != (direction == "") {
		return false
	}
	if sort == "" {
		return true
	}
	if direction != "asc" && direction != "desc" {
		return false
	}
	return validOptional(sort, allowed...)
}

func (routes waveFiveReadRoutes) writeBoundedJSON(writer http.ResponseWriter, value any) {
	encoded, err := json.Marshal(value)
	if err != nil || uint64(len(encoded)+1) > routes.config.ResponseBytes {
		writeFailure(writer, FailureSet{Dependency: accessread.ErrUnavailable})
		return
	}
	writer.Header().Set("Cache-Control", "no-store")
	writer.Header().Set("Content-Type", "application/json")
	writer.WriteHeader(http.StatusOK)
	_, _ = writer.Write(append(encoded, '\n'))
}

func (routes waveFiveReadRoutes) writePolicyFailure(writer http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, policyread.ErrInvalidInput):
		writeFailure(writer, FailureSet{Schema: err})
	case errors.Is(err, policyread.ErrNotFound):
		writeFailure(writer, FailureSet{Resource: err})
	case errors.Is(err, policyread.ErrForbidden):
		writeFailure(writer, FailureSet{Authorization: err})
	default:
		writeFailure(writer, FailureSet{Dependency: err})
	}
}

func (routes waveFiveReadRoutes) writeAccessFailure(writer http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, accessread.ErrInvalidInput):
		writeFailure(writer, FailureSet{Schema: err})
	case errors.Is(err, accessread.ErrForbidden):
		writeFailure(writer, FailureSet{Authorization: err})
	default:
		writeFailure(writer, FailureSet{Dependency: err})
	}
}

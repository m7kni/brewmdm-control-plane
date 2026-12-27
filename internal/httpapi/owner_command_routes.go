package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"

	"github.com/go-chi/chi/v5"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/command"
	"github.com/m7kni/brewmdm-control-plane/internal/targetplatform"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

type OwnerCommandService interface {
	CreateCommand(context.Context, auth.Session, command.ReadOnlySubcommand, *protocol.HomebrewPackageReferenceV1, []string) (command.CommandInvocation, error)
	CreateGroupCommand(context.Context, auth.Session, command.ReadOnlySubcommand, *protocol.HomebrewPackageReferenceV1, []string) (command.CommandInvocation, error)
	ListCommands(context.Context, auth.Session, string, uint64) (any, error)
}

// OwnerCommandGroupResolver resolves an explicit immutable group revision to its endpoint snapshot.
// Wiring must delegate to groups.Service.ReadRevision; it must never resolve a moving current revision.
type OwnerCommandGroupResolver interface {
	ResolveCommandGroup(context.Context, auth.Session, string, uint64) ([]string, error)
}
type OwnerCommandRoutesConfig struct {
	Sessions       OwnerEnrollmentSessions
	Service        OwnerCommandService
	ExpectedOrigin string
	RequestBytes   uint64
	Groups         OwnerCommandGroupResolver
}

func MountOwnerCommandRoutes(r chi.Router, c OwnerCommandRoutesConfig) error {
	if r == nil || c.Sessions == nil || c.Service == nil || !validHTTPSOrigin(c.ExpectedOrigin) || c.RequestBytes == 0 {
		return errors.New("command owner dependencies are required")
	}
	limits, err := adminapi.LimitsV1()
	if err != nil {
		return err
	}
	x := ownerCommandRoutes{pageItems: limits.PageItems, browser: ownerEnrollmentRoutes{sessions: c.Sessions, expectedOrigin: c.ExpectedOrigin}, service: c.Service, groups: c.Groups, requestBytes: c.RequestBytes}
	r.Method(http.MethodGet, "/api/v1/commands", agentOperation{authz.CommandsRead, x.list})
	r.Method(http.MethodPost, "/api/v1/commands", agentOperation{authz.CommandsRun, x.create})
	return nil
}

type ownerCommandRoutes struct {
	browser      ownerEnrollmentRoutes
	service      OwnerCommandService
	groups       OwnerCommandGroupResolver
	requestBytes uint64
	pageItems    uint64
}

func (x ownerCommandRoutes) list(w http.ResponseWriter, r *http.Request) {
	if !x.validRead(r) {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	s, ok := x.browser.authorizeRequest(w, r)
	if !ok {
		return
	}
	v, e := x.service.ListCommands(r.Context(), s, r.URL.Query().Get("before"), x.pageItems)
	if errors.Is(e, command.ErrInvalid) {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	if e != nil {
		x.failure(w, e)
		return
	}
	writeNoStoreJSON(w, http.StatusOK, v)
}
func (x ownerCommandRoutes) create(w http.ResponseWriter, r *http.Request) {
	if !x.browser.validSchemaRequest(r) || headerPresent(r, "Content-Encoding") || headerPresent(r, "Idempotency-Key") {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	raw, e := io.ReadAll(http.MaxBytesReader(w, r.Body, int64(x.requestBytes))) // #nosec G115 -- the configured request bound is far below MaxInt64.
	if e != nil {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	var body struct {
		Subcommand        command.ReadOnlySubcommand           `json:"subcommand"`
		TargetEndpointIDs []string                             `json:"targetEndpointIds"`
		Target            *protocol.HomebrewPackageReferenceV1 `json:"target"`
		TargetGroup       *struct {
			GroupID  string `json:"groupId"`
			Revision uint64 `json:"revision"`
		} `json:"targetGroup"`
	}
	if json.NewDecoder(bytes.NewReader(raw)).Decode(&body) != nil || !body.Subcommand.Valid() || (len(body.TargetEndpointIDs) == 0 && body.TargetGroup == nil) || (len(body.TargetEndpointIDs) != 0 && body.TargetGroup != nil) {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	var exact map[string]json.RawMessage
	if json.Unmarshal(raw, &exact) != nil || len(exact) < 2 || len(exact) > 3 {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	s, ok := x.browser.authorizeRequest(w, r)
	if !ok {
		return
	}
	if commandTargetRequired(body.Subcommand) != (body.Target != nil) {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	targets := body.TargetEndpointIDs
	if body.TargetGroup != nil {
		if x.groups == nil || !canonicalid.Valid(body.TargetGroup.GroupID) || body.TargetGroup.Revision == 0 {
			writeFailure(w, FailureSet{Schema: errInvalidRequest})
			return
		}
		targets, e = x.groups.ResolveCommandGroup(r.Context(), s, body.TargetGroup.GroupID, body.TargetGroup.Revision)
		if e != nil {
			writeDeviceGroupFailure(w, e)
			return
		}
		if len(targets) == 0 {
			writeFailure(w, FailureSet{Schema: errInvalidRequest})
			return
		}
	}
	create := x.service.CreateCommand
	if body.TargetGroup != nil {
		create = x.service.CreateGroupCommand
	}
	v, e := create(r.Context(), s, body.Subcommand, body.Target, targets)
	if e != nil {
		x.failure(w, e)
		return
	}
	writeNoStoreJSON(w, http.StatusCreated, v)
}
func commandTargetRequired(v command.ReadOnlySubcommand) bool {
	return v == command.CommandInfo || v == command.CommandDeps || v == command.CommandUses
}
func (x ownerCommandRoutes) validRead(r *http.Request) bool {
	return r != nil && validCommandListQuery(r.URL.Query()) && !headerPresent(r, "Content-Type") && !headerPresent(r, "Content-Encoding") && !headerPresent(r, "Idempotency-Key") && ownerTransportHeader(r, "Sec-Fetch-Site", "same-origin") && ownerTransportHeader(r, "Sec-Fetch-Mode", "cors")
}

// The only query the list takes is one before cursor.
func validCommandListQuery(query url.Values) bool {
	before := query["before"]
	return len(query) == 0 || len(query) == 1 && len(before) == 1 && canonicalid.Valid(before[0])
}

func (x ownerCommandRoutes) failure(w http.ResponseWriter, e error) {
	// A lost policy key also wraps the general command conflict.
	if writePolicyKeyLost(w, e) {
		return
	}
	if errors.Is(e, targetplatform.ErrLinux) || errors.Is(e, command.ErrConflict) {
		writeFailure(w, FailureSet{State: e})
		return
	}
	if errors.Is(e, command.ErrInvalid) {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	if errors.Is(e, command.ErrForbidden) {
		writeFailure(w, FailureSet{Authorization: e})
		return
	}
	writeFailure(w, FailureSet{Dependency: e})
}

package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net/http"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/command"
	"github.com/m7kni/brewmdm-control-plane/internal/targetplatform"
	"github.com/m7kni/brewmdm-control-plane/internal/vettedcommand"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

type VettedCommandService interface {
	List(context.Context, auth.Session) ([]vettedcommand.Check, error)
	Save(context.Context, auth.Session, vettedcommand.SaveInput) (vettedcommand.Check, error)
	Start(context.Context, auth.Session, string) (vettedcommand.Run, error)
	AssociateSchedule(context.Context, auth.Session, string, string) error
	SetGroups(context.Context, auth.Session, string, []string) ([]vettedcommand.GroupTarget, error)
}
type VettedCommandRoutesConfig struct {
	Sessions       OwnerEnrollmentSessions
	Service        VettedCommandService
	ExpectedOrigin string
	RequestBytes   uint64
}

// MountVettedCommandRoutes is the named console entry point for saved checks.
func MountVettedCommandRoutes(r chi.Router, c *VettedCommandRoutesConfig) error {
	// The frozen router currently carries an intentionally empty placeholder;
	// integration supplies the complete config in the composition root.
	if c == nil {
		return nil
	}
	if r == nil || c.Sessions == nil || c.Service == nil || !validHTTPSOrigin(c.ExpectedOrigin) || c.RequestBytes == 0 || c.RequestBytes > math.MaxInt64 {
		return errors.New("vetted command route dependencies are required")
	}
	x := vettedCommandRoutes{browser: ownerEnrollmentRoutes{sessions: c.Sessions, expectedOrigin: c.ExpectedOrigin}, service: c.Service, requestBytes: c.RequestBytes}
	r.Method(http.MethodGet, "/api/v1/vetted-commands", agentOperation{authz.CommandsRead, x.list})
	r.Method(http.MethodPost, "/api/v1/vetted-commands", agentOperation{authz.VettedCommandsManage, x.save})
	r.Method(http.MethodPost, "/api/v1/vetted-commands/{checkId}/runs", agentOperation{authz.VettedCommandsRun, x.start})
	r.Method(http.MethodPost, "/api/v1/vetted-commands/{checkId}/schedules/{scheduleId}", agentOperation{authz.VettedCommandsManage, x.associateSchedule})
	r.Method(http.MethodPut, "/api/v1/vetted-commands/{checkId}/groups", agentOperation{authz.VettedCommandsManage, x.setGroups})
	return nil
}

// setGroups replaces the groups a saved check is assigned to. The body is
// exactly {"groupIds": [...]}; an empty list withdraws every group.
func (x vettedCommandRoutes) setGroups(w http.ResponseWriter, r *http.Request) {
	s, body, ok := x.writeRequest(w, r)
	if !ok {
		return
	}
	var input struct {
		GroupIDs *[]string `json:"groupIds"`
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	checkID := chi.URLParam(r, "checkId")
	if decoder.Decode(&input) != nil || decoder.More() || input.GroupIDs == nil || !canonicalid.Valid(checkID) {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	for _, id := range *input.GroupIDs {
		if !canonicalid.Valid(id) {
			writeFailure(w, FailureSet{Schema: errInvalidRequest})
			return
		}
	}
	groups, err := x.service.SetGroups(r.Context(), s, checkID, *input.GroupIDs)
	if err != nil {
		if errors.Is(err, vettedcommand.ErrInvalid) {
			writeFailure(w, FailureSet{Schema: errInvalidRequest})
			return
		}
		x.failure(w, err)
		return
	}
	writeNoStoreJSON(w, http.StatusOK, map[string]any{"groups": groups})
}
func (x vettedCommandRoutes) associateSchedule(w http.ResponseWriter, r *http.Request) {
	s, body, ok := x.writeRequest(w, r)
	if !ok {
		return
	}
	var exact map[string]json.RawMessage
	checkID, scheduleID := chi.URLParam(r, "checkId"), chi.URLParam(r, "scheduleId")
	if json.Unmarshal(body, &exact) != nil || len(exact) != 0 || !canonicalid.Valid(checkID) || !canonicalid.Valid(scheduleID) {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	if err := x.service.AssociateSchedule(r.Context(), s, checkID, scheduleID); err != nil {
		x.failure(w, err)
		return
	}
	writeNoStoreJSON(w, http.StatusNoContent, nil)
}

type vettedCommandRoutes struct {
	browser      ownerEnrollmentRoutes
	service      VettedCommandService
	requestBytes uint64
}

func (x vettedCommandRoutes) list(w http.ResponseWriter, r *http.Request) {
	if !x.validRead(r) {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	s, ok := x.browser.authorizeRequest(w, r)
	if !ok {
		return
	}
	items, err := x.service.List(r.Context(), s)
	if err != nil {
		x.failure(w, err)
		return
	}
	writeNoStoreJSON(w, http.StatusOK, map[string]any{"items": items})
}
func (x vettedCommandRoutes) save(w http.ResponseWriter, r *http.Request) {
	s, body, ok := x.writeRequest(w, r)
	if !ok {
		return
	}
	var input struct {
		Name              string                               `json:"name"`
		Description       string                               `json:"description"`
		Subcommand        command.ReadOnlySubcommand           `json:"subcommand"`
		Target            *protocol.HomebrewPackageReferenceV1 `json:"target"`
		TargetEndpointIDs []string                             `json:"targetEndpointIds"`
	}
	if json.Unmarshal(body, &input) != nil {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	var exact map[string]json.RawMessage
	if json.Unmarshal(body, &exact) != nil || len(exact) != 5 {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	check, err := x.service.Save(r.Context(), s, vettedcommand.SaveInput{Name: input.Name, Description: input.Description, Subcommand: input.Subcommand, Target: input.Target, TargetEndpointIDs: input.TargetEndpointIDs})
	if err != nil {
		x.failure(w, err)
		return
	}
	writeNoStoreJSON(w, http.StatusCreated, check)
}
func (x vettedCommandRoutes) start(w http.ResponseWriter, r *http.Request) {
	s, body, ok := x.writeRequest(w, r)
	if !ok {
		return
	}
	var exact map[string]json.RawMessage
	if json.Unmarshal(body, &exact) != nil || len(exact) != 0 || !canonicalid.Valid(chi.URLParam(r, "checkId")) {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	run, err := x.service.Start(r.Context(), s, chi.URLParam(r, "checkId"))
	if err != nil {
		x.failure(w, err)
		return
	}
	writeNoStoreJSON(w, http.StatusCreated, run)
}
func (x vettedCommandRoutes) writeRequest(w http.ResponseWriter, r *http.Request) (auth.Session, []byte, bool) {
	if !x.browser.validSchemaRequest(r) || headerPresent(r, "Content-Encoding") || headerPresent(r, "Idempotency-Key") {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return auth.Session{}, nil, false
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, int64(x.requestBytes))) // #nosec G115 -- route construction bounds RequestBytes to MaxInt64.
	if err != nil {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return auth.Session{}, nil, false
	}
	s, ok := x.browser.authorizeRequest(w, r)
	return s, body, ok
}
func (x vettedCommandRoutes) validRead(r *http.Request) bool {
	return r != nil && r.URL.RawQuery == "" && !headerPresent(r, "Content-Type") && !headerPresent(r, "Content-Encoding") && !headerPresent(r, "Idempotency-Key") && ownerTransportHeader(r, "Sec-Fetch-Site", "same-origin") && ownerTransportHeader(r, "Sec-Fetch-Mode", "cors")
}
func (x vettedCommandRoutes) failure(w http.ResponseWriter, err error) {
	// A lost policy key also wraps the general command conflict.
	if writePolicyKeyLost(w, err) {
		return
	}
	// Starting a saved check also returns errors from the command store.
	if errors.Is(err, targetplatform.ErrLinux) || errors.Is(err, command.ErrConflict) {
		writeFailure(w, FailureSet{State: err})
		return
	}
	if errors.Is(err, vettedcommand.ErrForbidden) || errors.Is(err, vettedcommand.ErrNotFound) || errors.Is(err, command.ErrForbidden) {
		writeFailure(w, FailureSet{Authorization: err})
		return
	}
	if errors.Is(err, vettedcommand.ErrInvalid) || errors.Is(err, command.ErrInvalid) {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	writeFailure(w, FailureSet{Dependency: err})
}

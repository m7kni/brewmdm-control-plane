package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/command"
	"github.com/m7kni/brewmdm-control-plane/internal/groups"
	"github.com/m7kni/brewmdm-control-plane/internal/targetplatform"
	"github.com/m7kni/brewmdm-control-plane/internal/vettedcommand"
	"github.com/m7kni/brewmdm-protocol/go/browserauth"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

type refusedCommand struct {
	OwnerCommandService
	VettedCommandService
	err error
}

func (s refusedCommand) ResolveCommandGroup(context.Context, auth.Session, string, uint64) ([]string, error) {
	return nil, s.err
}
func (s refusedCommand) CreateCommand(context.Context, auth.Session, command.ReadOnlySubcommand, *protocol.HomebrewPackageReferenceV1, []string) (command.CommandInvocation, error) {
	return command.CommandInvocation{}, s.err
}
func (s refusedCommand) Save(context.Context, auth.Session, vettedcommand.SaveInput) (vettedcommand.Check, error) {
	return vettedcommand.Check{}, s.err
}
func (s refusedCommand) Start(context.Context, auth.Session, string) (vettedcommand.Run, error) {
	return vettedcommand.Run{}, s.err
}

func TestCommandRefusalsKeepTheirFailureClass(t *testing.T) {
	session := auth.Session{ID: uuid.NewString(), UserID: uuid.NewString(), Scope: auth.GeneralSession}
	sessions := ownerEnrollmentSessionAuthorizerFunc(func(context.Context, []byte, []byte, authz.SessionScope) (auth.Session, error) { return session, nil })
	const commands = "/api/v1/commands"
	const saved = "/api/v1/vetted-commands"
	run := saved + "/" + uuid.NewString() + "/runs"
	group := fmt.Sprintf(`{"subcommand":"list","targetGroup":{"groupId":%q,"revision":1}}`, uuid.NewString())
	direct := fmt.Sprintf(`{"subcommand":"list","targetEndpointIds":[%q]}`, uuid.NewString())
	const check = `{"name":"","description":"","subcommand":"list","target":null,"targetEndpointIds":[]}`
	for _, tc := range []struct {
		name, path, body string
		err              error
		status           int
		code             string
	}{
		{"group revision missing", commands, group, groups.ErrNotFound, 404, "not-found"},
		{"group read refused", commands, group, groups.ErrForbidden, 403, "forbidden"},
		{"group revision invalid", commands, group, groups.ErrInvalid, 400, "invalid-request"},
		{"invalid targets", commands, direct, command.ErrInvalid, 400, "invalid-request"},
		{"target state changed", commands, direct, command.ErrConflict, 409, "invalid-state"},
		{"invalid saved check", saved, check, vettedcommand.ErrInvalid, 400, "invalid-request"},
		{"unsupported saved target", saved, check, fmt.Errorf("%w: %w", vettedcommand.ErrInvalid, targetplatform.ErrLinux), 409, "invalid-state"},
		{"saved run permission", run, "{}", command.ErrForbidden, 403, "forbidden"},
		{"saved run state", run, "{}", command.ErrConflict, 409, "invalid-state"},
		{"saved run targets", run, "{}", command.ErrInvalid, 400, "invalid-request"},
		{"unavailable", commands, group, groups.ErrUnavailable, 503, "unavailable"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			router := chi.NewRouter()
			service := refusedCommand{err: tc.err}
			if err := MountOwnerCommandRoutes(router, OwnerCommandRoutesConfig{Service: service, Sessions: sessions, Groups: service, ExpectedOrigin: ownerEnrollmentTestOrigin, RequestBytes: 4096}); err != nil {
				t.Fatal(err)
			}
			if err := MountVettedCommandRoutes(router, &VettedCommandRoutesConfig{Service: service, Sessions: sessions, ExpectedOrigin: ownerEnrollmentTestOrigin, RequestBytes: 4096}); err != nil {
				t.Fatal(err)
			}
			req := ownerEnrollmentRequest(http.MethodPost, tc.path, tc.body, bytes.Repeat([]byte{1}, int(browserauth.BrowserAuthGeneralSessionTokenBytes)), bytes.Repeat([]byte{2}, int(browserauth.BrowserAuthGeneralSessionCsrfTokenBytes)))
			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, req)
			if errors.Is(tc.err, targetplatform.ErrLinux) {
				var failure struct {
					Error, Cause, RequestID string
					Retryable               *bool
				}
				if err := json.Unmarshal(rec.Body.Bytes(), &failure); err != nil || rec.Code != tc.status || failure.Error != tc.code || failure.Cause != linuxTargetCause || failure.Retryable == nil || *failure.Retryable || failure.RequestID == "" || failure.RequestID != rec.Header().Get("X-Request-ID") || rec.Header().Get("Cache-Control") != "no-store" {
					t.Fatalf("Linux refusal lost its specific explanation: %d %s", rec.Code, rec.Body)
				}
				return
			}
			assertPublicFailure(t, rec, tc.status, tc.code)
		})
	}
}

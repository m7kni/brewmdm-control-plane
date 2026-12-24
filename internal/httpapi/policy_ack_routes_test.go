package httpapi

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/policyack"
	ack "github.com/m7kni/brewmdm-protocol/go/policyapplicationacknowledgement"
)

type policyAckAuthorizer struct {
	device string
	err    error
}

func (a policyAckAuthorizer) Authorize(context.Context, endpoint.SessionTokenDigest) (string, error) {
	return a.device, a.err
}

type policyAckService struct {
	calls  int
	result policyack.Result
	err    error
}

func (s *policyAckService) AcceptDelivery(context.Context, endpoint.SessionTokenDigest, []byte, *uuid.UUID) (policyack.Result, error) {
	s.calls++
	return s.result, s.err
}

const policyAckBody = `{"schemaId":"urn:brewmdm:protocol:policy-application-acknowledgement:v1","protocolVersion":1,"acknowledgementId":"6e5e9f0d-4fe8-4b05-bbd6-9e651891ed70","effectiveRevision":42,"outcome":"applied","occurredAt":"2026-08-12T10:15:30Z"}`

func policyAckRequest(body string) *http.Request {
	r := httptest.NewRequest(http.MethodPost, "/agent/v1/policy/application-acknowledgements", bytes.NewBufferString(body))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Authorization", "Bearer "+base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{1}, 32)))
	return r
}

func TestPolicyAcknowledgementRouteRejectsNamedOtherDeviceBeforeService(t *testing.T) {
	t.Parallel()
	if _, err := ack.DecodeV1([]byte(`{"deviceId":"22222222-2222-4222-8222-222222222222",` + policyAckBody[1:])); err == nil {
		t.Fatal("named other device accepted")
	}
}
func TestPolicyAcknowledgementRouteRefusesUndeliveredRevision(t *testing.T) {
	t.Parallel()
	s := &policyAckService{err: policyack.ErrUndelivered}
	r := httptest.NewRecorder()
	x := policyAcknowledgementRoutes{authority: policyAckAuthorizer{device: "11111111-1111-4111-8111-111111111111"}, service: s}
	x.accept(r, policyAckRequest(policyAckBody))
	if r.Code != http.StatusConflict || s.calls != 1 {
		t.Fatalf("status=%d calls=%d", r.Code, s.calls)
	}
}
func TestPolicyAcknowledgementRouteReturnsCommittedReceipt(t *testing.T) {
	t.Parallel()
	s := &policyAckService{result: policyack.Result{Status: "committed", ReceivedAt: time.Date(2026, 8, 12, 10, 16, 0, 0, time.UTC)}}
	r := httptest.NewRecorder()
	x := policyAcknowledgementRoutes{authority: policyAckAuthorizer{device: "11111111-1111-4111-8111-111111111111"}, service: s}
	x.accept(r, policyAckRequest(policyAckBody))
	if r.Code != http.StatusOK || s.calls != 1 {
		t.Fatalf("status=%d calls=%d", r.Code, s.calls)
	}
}
func TestPolicyAcknowledgementRouteRejectsUnauthorized(t *testing.T) {
	t.Parallel()
	s := &policyAckService{}
	r := httptest.NewRecorder()
	x := policyAcknowledgementRoutes{authority: policyAckAuthorizer{err: ErrAgentSessionUnauthorized}, service: s}
	x.accept(r, policyAckRequest(policyAckBody))
	if r.Code != http.StatusUnauthorized || s.calls != 0 {
		t.Fatalf("status=%d calls=%d", r.Code, s.calls)
	}
}
func TestPolicyAcknowledgementRouteMapsConflictingReuse(t *testing.T) {
	t.Parallel()
	s := &policyAckService{err: policyack.ErrConflict}
	r := httptest.NewRecorder()
	x := policyAcknowledgementRoutes{authority: policyAckAuthorizer{device: "11111111-1111-4111-8111-111111111111"}, service: s}
	x.accept(r, policyAckRequest(policyAckBody))
	if r.Code != http.StatusConflict || !errors.Is(s.err, policyack.ErrConflict) {
		t.Fatalf("status=%d", r.Code)
	}
}

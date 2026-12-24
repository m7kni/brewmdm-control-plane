package httpapi

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/versionlock"
)

type versionLockReceiptAuthority struct{ err error }

func (a versionLockReceiptAuthority) Authorize(context.Context, endpoint.SessionTokenDigest) (string, error) {
	return "11111111-1111-4111-8111-111111111111", a.err
}

type versionLockReceiptService struct {
	calls  int
	result versionlock.ReceiptResult
	err    error
}

func (s *versionLockReceiptService) AcceptApplicationReceipt(context.Context, endpoint.SessionTokenDigest, []byte) (versionlock.ReceiptResult, error) {
	s.calls++
	return s.result, s.err
}

func versionLockReceiptRequest(body string) *http.Request {
	r := httptest.NewRequest(http.MethodPost, "/agent/v1/version-lock/application-receipts", bytes.NewBufferString(body))
	r.Header.Set("Content-Type", "application/json")
	token := sha256.Sum256([]byte("version-lock-receipt"))
	r.Header.Set("Authorization", "Bearer "+base64.RawURLEncoding.EncodeToString(token[:]))
	return r
}

func TestVersionLockReceiptRouteReturnsCommittedAndRejectsMalformedTransport(t *testing.T) {
	t.Parallel()
	service := &versionLockReceiptService{result: versionlock.ReceiptResult{Status: "committed", ReceivedAt: time.Date(2026, 8, 30, 12, 0, 0, 0, time.UTC)}}
	r := httptest.NewRecorder()
	versionLockReceiptRoutes{authority: versionLockReceiptAuthority{}, service: service}.accept(r, versionLockReceiptRequest(`{}`))
	if r.Code != http.StatusOK || service.calls != 1 {
		t.Fatalf("committed status=%d calls=%d", r.Code, service.calls)
	}
	service.calls = 0
	bad := versionLockReceiptRequest(`{}`)
	bad.Header.Set("Content-Encoding", "gzip")
	r = httptest.NewRecorder()
	versionLockReceiptRoutes{authority: versionLockReceiptAuthority{}, service: service}.accept(r, bad)
	if r.Code != http.StatusBadRequest || service.calls != 0 {
		t.Fatalf("malformed status=%d calls=%d", r.Code, service.calls)
	}
}

func TestMountVersionLockReceiptRoutesServesTheFrozenPath(t *testing.T) {
	t.Parallel()
	service := &versionLockReceiptService{result: versionlock.ReceiptResult{Status: "replayed", ReceivedAt: time.Date(2026, 8, 30, 12, 0, 0, 0, time.UTC)}}
	router := chi.NewRouter()
	if err := MountVersionLockReceiptRoutes(router, VersionLockReceiptRoutesConfig{Authority: versionLockReceiptAuthority{}, Service: service}); err != nil {
		t.Fatal(err)
	}
	response := httptest.NewRecorder()
	router.ServeHTTP(response, versionLockReceiptRequest(`{}`))
	if response.Code != http.StatusOK || service.calls != 1 {
		t.Fatalf("mounted status=%d calls=%d", response.Code, service.calls)
	}
}

func TestVersionLockReceiptRouteMapsAuthorityAndImmutableConflict(t *testing.T) {
	t.Parallel()
	for _, want := range []struct {
		err    error
		status int
	}{{versionlock.ErrUnauthorized, http.StatusUnauthorized}, {versionlock.ErrConflict, http.StatusConflict}} {
		service := &versionLockReceiptService{err: want.err}
		r := httptest.NewRecorder()
		versionLockReceiptRoutes{authority: versionLockReceiptAuthority{}, service: service}.accept(r, versionLockReceiptRequest(`{}`))
		if r.Code != want.status || service.calls != 1 {
			t.Fatalf("err=%v status=%d calls=%d", want.err, r.Code, service.calls)
		}
	}
}

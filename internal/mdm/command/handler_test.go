package command

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/google/uuid"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/micromdm/nanomdm/mdm"
	"github.com/micromdm/nanomdm/test/protocol"
	"github.com/micromdm/plist"
)

func TestConnectHandlerSimulatorNotNowReturnsZeroByteSessionEnd(t *testing.T) {
	service := &simulatorCommandService{id: uuid.New()}
	server := httptest.NewServer(NewHandler(HandlerConfig{Verifier: commandAcceptingVerifier{}, Service: service}))
	defer server.Close()
	transport := commandSimulatorTransport(t, server)
	results := &mdm.CommandResults{Enrollment: mdm.Enrollment{UDID: "connect-simulator"}, CommandUUID: "command", Status: "NotNow"}
	body, err := plist.Marshal(results)
	if err != nil {
		t.Fatal(err)
	}
	response, err := transport.DoReportResultsAndFetchNext(context.Background(), bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK || response.ContentLength > 0 {
		t.Fatalf("NotNow response = status:%d length:%d; want zero-byte 200", response.StatusCode, response.ContentLength)
	}
	if service.status != "NotNow" {
		t.Fatalf("reported status = %q", service.status)
	}
}

func TestConnectHandlerReturnsRetryableStatusWhenResultIsNotCommitted(t *testing.T) {
	service := &simulatorCommandService{id: uuid.New(), err: errors.New("database unavailable")}
	results := &mdm.CommandResults{Enrollment: mdm.Enrollment{UDID: "connect-simulator"}, CommandUUID: "command", Status: "Acknowledged"}
	body, err := plist.Marshal(results)
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPut, mdmboundary.ConnectPath, bytes.NewReader(body))
	response := httptest.NewRecorder()
	NewHandler(HandlerConfig{Verifier: commandAcceptingVerifier{}, Service: service}).ServeHTTP(response, request)
	if response.Code != http.StatusServiceUnavailable {
		t.Fatalf("uncommitted result status = %d, want %d", response.Code, http.StatusServiceUnavailable)
	}
}

func TestConnectHandlerDiscardsObsoleteResultAndContinuesCurrentQueue(t *testing.T) {
	for _, next := range []string{"", "next-command"} {
		t.Run(next, func(t *testing.T) {
			service := &simulatorCommandService{id: uuid.New(), err: ErrUnknownCommand, next: []byte(next)}
			body, err := plist.Marshal(&mdm.CommandResults{Enrollment: mdm.Enrollment{UDID: "connect-simulator"}, CommandUUID: "cleared-during-reauthentication", Status: "Acknowledged"})
			if err != nil {
				t.Fatal(err)
			}
			response := httptest.NewRecorder()
			request := httptest.NewRequest(http.MethodPut, mdmboundary.ConnectPath, bytes.NewReader(body))
			NewHandler(HandlerConfig{Verifier: commandAcceptingVerifier{}, Service: service}).ServeHTTP(response, request)
			if response.Code != http.StatusOK || response.Body.String() != next || service.status != "Idle" {
				t.Fatalf("obsolete result response = %d %q, next queue status = %q", response.Code, response.Body.String(), service.status)
			}
		})
	}
}

type commandAcceptingVerifier struct{}

func (commandAcceptingVerifier) VerifyRequest(*http.Request, []byte) (*x509.Certificate, error) {
	return nil, nil
}

type simulatorCommandService struct {
	id     uuid.UUID
	status string
	err    error
	next   []byte
}

func (service *simulatorCommandService) ResolveEnrolment(context.Context, *x509.Certificate, *mdm.Enrollment) (uuid.UUID, error) {
	return service.id, nil
}

func (service *simulatorCommandService) ReportAndNextWithCertificate(_ context.Context, _ uuid.UUID, _ *x509.Certificate, _ *mdm.Enrollment, result Result) (Reply, error) {
	service.status = result.Status
	if errors.Is(service.err, ErrUnknownCommand) && result.CommandUUID == "" {
		return Reply{Body: service.next}, nil
	}
	return Reply{EndSession: true, Body: []byte{}}, service.err
}

func commandSimulatorTransport(t *testing.T, server *httptest.Server) *protocol.Transport {
	t.Helper()
	transport, _ := commandSimulatorTransportWithIdentity(t, server)
	return transport
}

func commandSimulatorTransportWithIdentity(t *testing.T, server *httptest.Server) (*protocol.Transport, *x509.Certificate) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "test connect simulator"}, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature}
	encoded, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certificate, err := x509.ParseCertificate(encoded)
	if err != nil {
		t.Fatal(err)
	}
	return protocol.NewTransport(
		protocol.WithSignMessage(),
		protocol.WithIdentityProvider(func(context.Context) (*x509.Certificate, crypto.PrivateKey, error) { return certificate, key, nil }),
		protocol.WithMDMURLs(server.URL+"/mdm/v1/connect", server.URL+"/mdm/v1/checkin"),
		protocol.WithClient(server.Client()),
	), certificate
}

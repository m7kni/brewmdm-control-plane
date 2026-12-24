package httpapi

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/brewconfiguration"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

func TestAgentBrewConfigurationAcknowledgementIsReceiptOnly(t *testing.T) {
	t.Parallel()
	authority := &agentCatalogueAuthorityFake{}
	reporter := &agentBrewConfigurationReporterFake{}
	router := chi.NewRouter()
	if err := MountAgentBrewConfigurationRoutes(router, AgentBrewConfigurationRoutesConfig{Authority: authority, Resolver: agentBrewConfigurationResolverFake{}, Reporter: reporter}); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte("selected document"))
	request, _ := agentCatalogueRequest(http.MethodPost, "/agent/v1/brew-configuration/acknowledgements", []byte(`{"revision":7,"digest":"`+hex.EncodeToString(digest[:])+`"}`))
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusNoContent || reporter.ackRevision != 7 || reporter.effectiveCalls != 0 {
		t.Fatalf("status=%d acknowledgement=%d effective=%d", response.Code, reporter.ackRevision, reporter.effectiveCalls)
	}
}

type agentBrewConfigurationResolverFake struct{}

func (agentBrewConfigurationResolverFake) ResolveBrewConfiguration(context.Context, string) ([]byte, error) {
	return protocol.EncodeBrewConfigurationV1(protocol.BrewConfigurationV1{HashRevision: protocol.BrewConfigurationV1HashRevision, IssuedAt: "2026-08-11T12:00:00Z"})
}

type agentBrewConfigurationReporterFake struct {
	ackRevision    uint64
	effectiveCalls int
}

func (f *agentBrewConfigurationReporterFake) Acknowledge(_ context.Context, _ string, revision uint64, _ string) error {
	f.ackRevision = revision
	return nil
}
func (f *agentBrewConfigurationReporterFake) ReportEffective(context.Context, string, brewconfiguration.Document) error {
	f.effectiveCalls++
	return nil
}

package httpapi

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/command"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

type commandOfferResolverFake struct{ calls int }

func (f *commandOfferResolverFake) NextCommandOffer(context.Context, string) (protocol.CommandOfferV1, error) {
	f.calls++
	return protocol.CommandOfferV1{}, command.ErrNotFound
}

type commandReporterFake struct {
	chunks, results, failures int
	err                       error
}

func (f *commandReporterFake) StoreCommandOutputChunk(context.Context, string, protocol.OperationOutputChunkV1) (protocol.OperationOutputChunkReceiptV1, error) {
	f.chunks++
	return protocol.OperationOutputChunkReceiptV1{}, f.err
}

func (f *commandReporterFake) ReportCommandResult(context.Context, string, protocol.CommandResultV1) (protocol.CommandResultReceiptV1, error) {
	f.results++
	return protocol.CommandResultReceiptV1{}, f.err
}

func (f *commandReporterFake) ReportCommandFailure(context.Context, string, protocol.OperationFailureRequestV1) (protocol.OperationFailureReceiptV1, error) {
	f.failures++
	return protocol.OperationFailureReceiptV1{}, f.err
}

func TestAgentCommandOfferRequiresAuthenticatedEmptyGET(t *testing.T) {
	t.Parallel()
	resolver := &commandOfferResolverFake{}
	reporter := &commandReporterFake{}
	router := chi.NewRouter()
	if err := MountAgentCommandRoutes(router, AgentCommandRoutesConfig{Authority: &agentCatalogueAuthorityFake{}, Resolver: resolver, Reporter: reporter, IngressBytes: 4096}); err != nil {
		t.Fatal(err)
	}
	request, _ := agentCatalogueRequest(http.MethodGet, "/api/v1/agent/commands", nil)
	request.Header.Del("Content-Type")
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusNoContent || resolver.calls != 1 {
		t.Fatalf("offer status=%d calls=%d", response.Code, resolver.calls)
	}
	request, _ = agentCatalogueRequest(http.MethodGet, "/api/v1/agent/commands?unexpected=1", nil)
	request.Header.Del("Content-Type")
	response = httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusBadRequest || resolver.calls != 1 {
		t.Fatalf("query status=%d calls=%d", response.Code, resolver.calls)
	}
}

func TestAgentCommandPOSTDispatchesFrozenMessageFamilies(t *testing.T) {
	t.Parallel()
	digest := func(value string) string {
		sum := sha256.Sum256([]byte(value))
		return protocol.EncodeOperationDigestV1(sum)
	}
	operationID := "10000000-0000-4000-8000-000000000001"
	attemptID := "20000000-0000-4000-8000-000000000001"
	offerDigest := digest("offer")
	journalDigest := digest("journal")
	summary := []byte(`{"protocolVersion":1,"schemaId":"urn:brewmdm:protocol:operation-output-summary:v1","stderrCategories":["failure-network"],"stdoutCategories":["warning"],"termination":"exited-nonzero"}`)
	if _, err := protocol.DecodeOperationOutputSummaryV1(summary); err != nil {
		t.Fatal(err)
	}
	summaryDigest := sha256.Sum256(summary)
	encodedSummaryDigest := protocol.EncodeOperationDigestV1(summaryDigest)
	chunk := protocol.OperationOutputChunkV1{OperationBaseV1: protocol.OperationBaseV1{SchemaID: protocol.OperationOutputChunkV1SchemaID, ProtocolVersion: 1}, OperationID: operationID, DeliveryAttemptID: attemptID, OfferDigest: offerDigest, Ordinal: 0, PayloadDigest: encodedSummaryDigest, Payload: base64.RawURLEncoding.EncodeToString(summary)}
	manifest := protocol.OperationOutputManifestV1{OperationBaseV1: protocol.OperationBaseV1{SchemaID: protocol.OperationOutputManifestV1SchemaID, ProtocolVersion: 1}, Disposition: "captured", ChunkDigests: []string{encodedSummaryDigest}, AggregateDigest: encodedSummaryDigest, RedactedBytes: uint64(len(summary)), Truncated: false}
	result := protocol.CommandResultV1{OperationBaseV1: protocol.OperationBaseV1{SchemaID: protocol.CommandResultV1SchemaID, ProtocolVersion: 1}, OperationID: operationID, DeliveryAttemptID: attemptID, OfferDigest: offerDigest, JournalDigest: journalDigest, ExitStatus: 0, OutputManifest: manifest, CompletedAt: 1}
	failure := protocol.OperationFailureRequestV1{OperationBaseV1: protocol.OperationBaseV1{SchemaID: protocol.OperationFailureRequestV1SchemaID, ProtocolVersion: 1}, OperationID: operationID, DeliveryAttemptID: attemptID, OfferDigest: offerDigest, JournalDigest: journalDigest, Stage: "prelaunch", FailureReason: "policy-changed", FailedAt: 1}

	reporter := &commandReporterFake{}
	router := chi.NewRouter()
	if err := MountAgentCommandRoutes(router, AgentCommandRoutesConfig{Authority: &agentCatalogueAuthorityFake{}, Resolver: &commandOfferResolverFake{}, Reporter: reporter, IngressBytes: 4096}); err != nil {
		t.Fatal(err)
	}
	for _, message := range []any{chunk, result, failure} {
		raw, err := json.Marshal(message)
		if err != nil {
			t.Fatal(err)
		}
		request, _ := agentCatalogueRequest(http.MethodPost, "/api/v1/agent/commands", raw)
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		if response.Code != http.StatusOK {
			t.Fatalf("post status=%d body=%s", response.Code, response.Body.String())
		}
	}
	if reporter.chunks != 1 || reporter.results != 1 || reporter.failures != 1 {
		t.Fatalf("dispatch chunks=%d results=%d failures=%d", reporter.chunks, reporter.results, reporter.failures)
	}
	// A report the server could not judge is not the agent's bad request.
	for want, reportErr := range map[int]error{
		http.StatusBadRequest:         command.ErrConflict,
		http.StatusServiceUnavailable: command.ErrUnavailable,
	} {
		reporter.err = reportErr
		for _, message := range []any{chunk, result, failure} {
			raw, err := json.Marshal(message)
			if err != nil {
				t.Fatal(err)
			}
			request, _ := agentCatalogueRequest(http.MethodPost, "/api/v1/agent/commands", raw)
			response := httptest.NewRecorder()
			router.ServeHTTP(response, request)
			if response.Code != want {
				t.Errorf("%v answered %d, want %d", reportErr, response.Code, want)
			}
		}
	}
}

package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/compliance"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/inventory"
	"github.com/m7kni/brewmdm-control-plane/internal/policy"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

type AgentInventoryHTTPReceipt struct {
	ID            string
	CollectedAt   time.Time
	AcceptedAt    time.Time
	BecameCurrent bool
}

type AgentInventoryHTTPResult struct {
	Status  string
	Receipt AgentInventoryHTTPReceipt
}

type AgentInventoryHTTPService interface {
	Accept(context.Context, endpoint.SessionTokenDigest, []byte) (AgentInventoryHTTPResult, error)
}

type AgentPolicyHTTPService interface {
	Bootstrap(context.Context, endpoint.SessionTokenDigest) ([]byte, error)
	EffectiveForDelivery(context.Context, endpoint.SessionTokenDigest) (policy.EffectiveDelivery, error)
}

type AgentComplianceHTTPService interface {
	Accept(context.Context, endpoint.SessionTokenDigest, []byte) (AgentComplianceHTTPResult, error)
}

type AgentComplianceHTTPReceipt struct {
	ExecutionID      string
	AcceptedAt       time.Time
	ComplianceStatus string
	Outcome          protocol.HomebrewContainmentOutcomeV1
}

type AgentComplianceHTTPResult struct {
	Status  string
	Receipt AgentComplianceHTTPReceipt
}

// AgentSessionAuthorizer establishes current device-session authority before a
// route reads a request body. The operation must not extend or otherwise touch
// the session; each stateful service revalidates under its own locks.
type AgentSessionAuthorizer interface {
	Authorize(context.Context, endpoint.SessionTokenDigest) (string, error)
}

type AgentWaveTwoRoutesConfig struct {
	Authority  AgentSessionAuthorizer
	Inventory  AgentInventoryHTTPService
	Policy     AgentPolicyHTTPService
	Compliance AgentComplianceHTTPService
}

func MountAgentWaveTwoRoutes(router chi.Router, config AgentWaveTwoRoutesConfig) error {
	if router == nil || config.Authority == nil || config.Inventory == nil || config.Policy == nil || config.Compliance == nil {
		return errors.New("complete Wave 2 agent route dependencies are required")
	}
	routes := agentWaveTwoRoutes{authority: config.Authority, inventory: config.Inventory, policy: config.Policy, compliance: config.Compliance}
	router.Post("/agent/v1/inventory/homebrew/snapshots", routes.acceptInventory)
	router.Post("/agent/v1/policy/trust-bootstrap", routes.bootstrapPolicy)
	router.Get("/agent/v1/policy/effective", routes.effectivePolicy)
	router.Post("/agent/v1/policy/homebrew/containment-reports", routes.acceptContainment)
	return nil
}

type AdvisoryRefreshScheduler interface{ Schedule() }

type inventoryHTTPAdapter struct {
	service  *inventory.Service
	advisory AdvisoryRefreshScheduler
}

func NewAgentInventoryHTTPService(service *inventory.Service) AgentInventoryHTTPService {
	return inventoryHTTPAdapter{service: service}
}

// NewAgentInventoryHTTPServiceWithAdvisoryRefresh schedules derived advisory
// work only after a committed inventory head advance. It never adds provider
// latency to the endpoint acknowledgement path.
func NewAgentInventoryHTTPServiceWithAdvisoryRefresh(service *inventory.Service, scheduler AdvisoryRefreshScheduler) AgentInventoryHTTPService {
	return inventoryHTTPAdapter{service: service, advisory: scheduler}
}

func (adapter inventoryHTTPAdapter) Accept(ctx context.Context, token endpoint.SessionTokenDigest, raw []byte) (AgentInventoryHTTPResult, error) {
	if adapter.service == nil {
		return AgentInventoryHTTPResult{}, inventory.ErrUnavailable
	}
	result, err := adapter.service.Accept(ctx, token, raw)
	if err != nil {
		return AgentInventoryHTTPResult{}, err
	}
	receipt := result.Receipt()
	if receipt.PackagesChanged() && adapter.advisory != nil {
		adapter.advisory.Schedule()
	}
	return AgentInventoryHTTPResult{Status: result.Status(), Receipt: AgentInventoryHTTPReceipt{
		ID: receipt.ID(), CollectedAt: receipt.CollectedAt(), AcceptedAt: receipt.AcceptedAt(), BecameCurrent: receipt.BecameCurrent(),
	}}, nil
}

type agentWaveTwoRoutes struct {
	authority  AgentSessionAuthorizer
	inventory  AgentInventoryHTTPService
	policy     AgentPolicyHTTPService
	compliance AgentComplianceHTTPService
}

type complianceHTTPAdapter struct{ service *compliance.Service }

func NewAgentComplianceHTTPService(service *compliance.Service) AgentComplianceHTTPService {
	return complianceHTTPAdapter{service: service}
}

func (adapter complianceHTTPAdapter) Accept(ctx context.Context, token endpoint.SessionTokenDigest, raw []byte) (AgentComplianceHTTPResult, error) {
	if adapter.service == nil {
		return AgentComplianceHTTPResult{}, compliance.ErrUnavailable
	}
	result, err := adapter.service.Accept(ctx, token, raw)
	if err != nil {
		return AgentComplianceHTTPResult{}, err
	}
	receipt := result.Receipt()
	return AgentComplianceHTTPResult{Status: result.Status(), Receipt: AgentComplianceHTTPReceipt{
		ExecutionID: receipt.ExecutionID(), AcceptedAt: receipt.AcceptedAt(), ComplianceStatus: receipt.ComplianceStatus(), Outcome: receipt.Outcome(),
	}}, nil
}

func (routes agentWaveTwoRoutes) acceptInventory(writer http.ResponseWriter, request *http.Request) {
	if !exactSingletonHeader(request, "Content-Type", "application/json") || headerPresent(request, "Content-Encoding") || headerPresent(request, "Idempotency-Key") {
		agentSchemaFailure(writer)
		return
	}
	digest, _, ok := agentBearerDigests(request)
	if !ok {
		agentAuthenticationFailure(writer)
		return
	}
	if !routes.authorize(writer, request, endpoint.SessionTokenDigest(digest)) {
		return
	}
	if protocol.HomebrewInventorySnapshotV2IngressBytes >= uint64(math.MaxInt64) || request.Body == nil {
		writeFailure(writer, FailureSet{Dependency: inventory.ErrUnavailable})
		return
	}
	maximum := int64(protocol.HomebrewInventorySnapshotV2IngressBytes)
	raw, err := io.ReadAll(io.LimitReader(request.Body, maximum+1))
	if err != nil {
		writeFailure(writer, FailureSet{Dependency: err})
		return
	}
	if int64(len(raw)) > maximum {
		writeNoStoreJSON(writer, http.StatusRequestEntityTooLarge, map[string]string{"error": "request-too-large"})
		return
	}
	result, err := routes.inventory.Accept(request.Context(), endpoint.SessionTokenDigest(digest), raw)
	if err != nil {
		writeInventoryFailure(writer, err)
		return
	}
	if (result.Status != "committed" && result.Status != "replayed") || !canonicalid.Valid(result.Receipt.ID) || result.Receipt.CollectedAt.IsZero() || result.Receipt.AcceptedAt.IsZero() {
		writeFailure(writer, FailureSet{Dependency: inventory.ErrUnavailable})
		return
	}
	writeNoStoreJSON(writer, http.StatusOK, map[string]any{
		"status": result.Status,
		"receipt": map[string]any{
			"id": result.Receipt.ID, "collectedAt": result.Receipt.CollectedAt.UTC(), "acceptedAt": result.Receipt.AcceptedAt.UTC(), "becameCurrent": result.Receipt.BecameCurrent,
		},
	})
}

func (routes agentWaveTwoRoutes) bootstrapPolicy(writer http.ResponseWriter, request *http.Request) {
	if headerPresent(request, "Content-Type") || headerPresent(request, "Content-Encoding") || headerPresent(request, "Idempotency-Key") {
		agentSchemaFailure(writer)
		return
	}
	digest, _, ok := agentBearerDigests(request)
	if !ok {
		agentAuthenticationFailure(writer)
		return
	}
	if !routes.authorize(writer, request, endpoint.SessionTokenDigest(digest)) {
		return
	}
	if !emptyBody(request) {
		agentSchemaFailure(writer)
		return
	}
	document, err := routes.policy.Bootstrap(request.Context(), endpoint.SessionTokenDigest(digest))
	if err != nil {
		writePolicyFailure(writer, err)
		return
	}
	writeExactJSON(writer, document)
}

func (routes agentWaveTwoRoutes) effectivePolicy(writer http.ResponseWriter, request *http.Request) {
	if headerPresent(request, "Content-Type") || headerPresent(request, "Content-Encoding") || headerPresent(request, "Idempotency-Key") {
		agentSchemaFailure(writer)
		return
	}
	digest, _, ok := agentBearerDigests(request)
	if !ok {
		agentAuthenticationFailure(writer)
		return
	}
	if !routes.authorize(writer, request, endpoint.SessionTokenDigest(digest)) {
		return
	}
	if !emptyBody(request) {
		agentSchemaFailure(writer)
		return
	}
	document, err := routes.policy.EffectiveForDelivery(request.Context(), endpoint.SessionTokenDigest(digest))
	if err != nil {
		// Contract: after authentication, ErrPolicyNotFound means this endpoint has
		// no assigned effective policy. Consumers converge to the empty desired
		// state; they must not treat 401, 503, or malformed signed payloads as empty.
		writePolicyFailure(writer, err)
		return
	}
	if !json.Valid(document.Transport) {
		writeFailure(writer, FailureSet{Dependency: policy.ErrPolicyUnavailable})
		return
	}
	if document.DeliveryID != nil {
		writer.Header().Set(policyDeliveryHeader, document.DeliveryID.String())
	}
	writeValidatedExactJSON(writer, document.Transport)
}

func (routes agentWaveTwoRoutes) acceptContainment(writer http.ResponseWriter, request *http.Request) {
	if !exactSingletonHeader(request, "Content-Type", "application/json") || headerPresent(request, "Content-Encoding") || headerPresent(request, "Idempotency-Key") {
		agentSchemaFailure(writer)
		return
	}
	digest, _, ok := agentBearerDigests(request)
	if !ok {
		agentAuthenticationFailure(writer)
		return
	}
	if !routes.authorize(writer, request, endpoint.SessionTokenDigest(digest)) {
		return
	}
	if protocol.HomebrewContainmentReportV1IngressBytes >= uint64(math.MaxInt64) || request.Body == nil {
		writeFailure(writer, FailureSet{Dependency: compliance.ErrUnavailable})
		return
	}
	maximum := int64(protocol.HomebrewContainmentReportV1IngressBytes)
	raw, err := io.ReadAll(io.LimitReader(request.Body, maximum+1))
	if err != nil {
		writeFailure(writer, FailureSet{Dependency: err})
		return
	}
	if int64(len(raw)) > maximum {
		writeNoStoreJSON(writer, http.StatusRequestEntityTooLarge, map[string]string{"error": "request-too-large"})
		return
	}
	result, err := routes.compliance.Accept(request.Context(), endpoint.SessionTokenDigest(digest), raw)
	if err != nil {
		writeComplianceFailure(writer, err)
		return
	}
	receipt := result.Receipt
	if (result.Status != "committed" && result.Status != "replayed") || !canonicalid.Valid(receipt.ExecutionID) || receipt.AcceptedAt.IsZero() || (receipt.ComplianceStatus != "compliant" && receipt.ComplianceStatus != "non-compliant") || !validContainmentReceiptOutcome(receipt.Outcome) {
		writeFailure(writer, FailureSet{Dependency: compliance.ErrUnavailable})
		return
	}
	writeNoStoreJSON(writer, http.StatusOK, map[string]any{
		"status": result.Status,
		"receipt": map[string]any{
			"executionId": receipt.ExecutionID, "acceptedAt": receipt.AcceptedAt.UTC(), "complianceStatus": receipt.ComplianceStatus, "outcome": receipt.Outcome,
		},
	})
}

func validContainmentReceiptOutcome(outcome protocol.HomebrewContainmentOutcomeV1) bool {
	return compliance.ValidContainmentOutcome(outcome)
}

func writeComplianceFailure(writer http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, compliance.ErrInvalidInput):
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
	case errors.Is(err, compliance.ErrUnauthorized):
		agentAuthenticationFailure(writer)
	case errors.Is(err, compliance.ErrConflict):
		writeNoStoreJSON(writer, http.StatusConflict, map[string]string{"error": "containment-conflict"})
	default:
		writeFailure(writer, FailureSet{Dependency: compliance.ErrUnavailable})
	}
}

func (routes agentWaveTwoRoutes) authorize(writer http.ResponseWriter, request *http.Request, digest endpoint.SessionTokenDigest) bool {
	deviceID, err := routes.authority.Authorize(request.Context(), digest)
	switch {
	case err == nil && canonicalid.Valid(deviceID):
		SetTrustedRequestDevice(request.Context(), deviceID)
		return true
	case err == nil:
		writeFailure(writer, FailureSet{Dependency: ErrAgentSessionUnavailable})
	case errors.Is(err, ErrAgentSessionUnauthorized):
		agentAuthenticationFailure(writer)
	default:
		writeFailure(writer, FailureSet{Dependency: err})
	}
	return false
}

func headerPresent(request *http.Request, name string) bool {
	return len(request.Header.Values(name)) != 0
}

func emptyBody(request *http.Request) bool {
	if request.Body == nil || request.Body == http.NoBody {
		return true
	}
	if request.ContentLength > 0 {
		return false
	}
	one := make([]byte, 1)
	count, err := request.Body.Read(one)
	return count == 0 && errors.Is(err, io.EOF)
}

func writeExactJSON(writer http.ResponseWriter, document []byte) {
	if !json.Valid(document) {
		writeFailure(writer, FailureSet{Dependency: policy.ErrPolicyUnavailable})
		return
	}
	writeValidatedExactJSON(writer, document)
}

func writeValidatedExactJSON(writer http.ResponseWriter, document []byte) {
	writer.Header().Set("Cache-Control", "no-store")
	writer.Header().Set("Content-Type", "application/json")
	writer.Header().Set("X-Content-Type-Options", "nosniff")
	writer.WriteHeader(http.StatusOK)
	_, _ = writer.Write(document) // #nosec G705 -- exact protocol JSON is validated and served as non-sniffable application/json.
}

func writeInventoryFailure(writer http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, inventory.ErrInvalidInput):
		agentSchemaFailure(writer)
	case errors.Is(err, inventory.ErrInvalidTenantContext):
		agentAuthenticationFailure(writer)
	case errors.Is(err, inventory.ErrConflict):
		writeNoStoreJSON(writer, http.StatusConflict, map[string]string{"error": "inventory-observation-conflict"})
	case errors.Is(err, inventory.ErrInvalidState):
		writeFailure(writer, FailureSet{State: err})
	default:
		writeFailure(writer, FailureSet{Dependency: err})
	}
}

func writePolicyFailure(writer http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, policy.ErrPolicyUnauthorized):
		agentAuthenticationFailure(writer)
	case errors.Is(err, policy.ErrPolicyNotFound):
		writeFailure(writer, FailureSet{Resource: err})
	default:
		writeFailure(writer, FailureSet{Dependency: err})
	}
}

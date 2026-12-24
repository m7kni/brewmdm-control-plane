package declarative

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
)

// ErrDeclarationNotFound tells the check-in transport to return the DDM
// removal response. It is intentionally distinct from ordinary failures.
var ErrDeclarationNotFound = errors.New("MDM declaration not found")

const (
	endpointTokens           = "tokens"
	endpointDeclarationItems = "declaration-items"
	endpointStatus           = "status"
)

const declarativeJSONContentType = "application/json"

type storedManifest struct {
	declarationsToken string
	manifest          []byte
	generation        int64
}

type storedPayload struct {
	declarationClass string
	declarationType  string
	identifier       string
	serverToken      string
	payload          []byte
}

type declarativeStore interface {
	manifest(context.Context, uuid.UUID, bool) (storedManifest, error)
	payload(context.Context, Request, string, string) (Response, error)
	status(context.Context, statusIngestion) error
	enabled(context.Context, uuid.UUID, mdmboundary.EnrolmentChannel) error
}

type service struct {
	store declarativeStore
	now   func() time.Time
}

func newService(store declarativeStore) *service {
	return &service{store: store, now: time.Now}
}

// Serve implements the four Apple declarative-management Endpoint values.
// HTTP status selection belongs to the check-in transport; this method
// distinguishes only an absent declaration from ordinary operational errors.
func (service *service) Serve(ctx context.Context, request Request) (Response, error) {
	if service == nil || service.store == nil || request.EnrolmentID == uuid.Nil {
		return Response{}, errors.New("declarative engine is unavailable")
	}
	if err := service.store.enabled(ctx, request.EnrolmentID, request.Channel); err != nil {
		return Response{}, err
	}
	switch request.Endpoint {
	case endpointTokens:
		manifest, err := service.store.manifest(ctx, request.EnrolmentID, false)
		if err != nil {
			return Response{}, err
		}
		body, err := json.Marshal(struct {
			SyncTokens struct {
				DeclarationsToken string `json:"DeclarationsToken"`
				Timestamp         string `json:"Timestamp"`
			} `json:"SyncTokens"`
		}{SyncTokens: struct {
			DeclarationsToken string `json:"DeclarationsToken"`
			Timestamp         string `json:"Timestamp"`
		}{DeclarationsToken: manifest.declarationsToken, Timestamp: service.now().UTC().Format(time.RFC3339)}})
		if err != nil {
			return Response{}, fmt.Errorf("encode synchronization tokens: %w", err)
		}
		return Response{ContentType: declarativeJSONContentType, Body: body}, nil
	case endpointDeclarationItems:
		manifest, err := service.store.manifest(ctx, request.EnrolmentID, true)
		if err != nil {
			return Response{}, err
		}
		return Response{ContentType: declarativeJSONContentType, Body: append([]byte(nil), manifest.manifest...)}, nil
	case endpointStatus:
		input, err := newStatusIngestion(request)
		if err != nil {
			var over statusBoundError
			if errors.As(err, &over) {
				// The device gets the same answer as for an outage and the
				// report is not stored, so this is where it says which Mac.
				obs.Logger(ctx).WarnContext(ctx, "declarative status report refused", "enrolment_id", request.EnrolmentID,
					"reason", over.Error(), "report_bytes", len(request.Data))
			}
			return Response{}, err
		}
		if over := input.projection.FactsOverBound; over > 0 {
			obs.Logger(ctx).WarnContext(ctx, "declarative status report stored without some entries", "enrolment_id", request.EnrolmentID,
				"facts_over_bound", over, "report_bytes", len(request.Data))
		}
		if err := service.store.status(ctx, input); err != nil {
			return Response{}, err
		}
		return Response{}, nil
	default:
		declarationClass, identifier, err := parseDeclarationEndpoint(request.Endpoint)
		if err != nil {
			return Response{}, err
		}
		response, err := service.store.payload(ctx, request, declarationClass, identifier)
		if errors.Is(err, ErrProtectedValueUnavailable) {
			// The device learns only that the declaration is absent or that it
			// should retry, so this says which one and why.
			obs.Logger(ctx).ErrorContext(ctx, "declaration not served: its protected value cannot be opened", "declaration_identifier", identifier, "permanent", errors.Is(err, ErrDeclarationNotFound))
			return Response{}, err
		}
		if errors.Is(err, errFencedVariableUnresolved) {
			obs.Logger(ctx).WarnContext(ctx, "declaration variable unresolved", "reason", errDeclarationVariableUnresolved.Error())
			return Response{}, errDeclarationVariableUnresolved
		}
		if errors.Is(err, errDeclarationVariableUnresolved) {
			obs.Logger(ctx).WarnContext(ctx, "declaration variable unresolved", "reason", errDeclarationVariableUnresolved.Error(),
				"declaration_identifier", identifier, "enrolment_id", request.EnrolmentID)
			return Response{}, errDeclarationVariableUnresolved
		}
		if errors.Is(err, ErrDeclarationNotFound) {
			return Response{}, ErrDeclarationNotFound
		}
		return response, err
	}
}

func encodeDeclarationResponse(payload storedPayload, class string) (Response, error) {
	if payload.declarationClass != class {
		return Response{}, ErrDeclarationNotFound
	}
	body, err := json.Marshal(struct {
		Type        string          `json:"Type"`
		Identifier  string          `json:"Identifier"`
		ServerToken string          `json:"ServerToken"`
		Payload     json.RawMessage `json:"Payload"`
	}{
		Type: payload.declarationType, Identifier: payload.identifier, ServerToken: payload.serverToken, Payload: json.RawMessage(payload.payload),
	})
	if err != nil {
		return Response{}, fmt.Errorf("encode declaration response: %w", err)
	}
	return Response{ContentType: declarativeJSONContentType, Body: body}, nil
}

// statusCredentialMask replaces a credential status item's value in the stored
// raw report. Items are matched by their Apple status item name, in the flat
// ("mdm.push-token") and nested ({"mdm":{"push-token":...}}) encodings, never by
// looking inside a value.
const statusCredentialMask = `"[masked]"`

func maskCredentialStatusItems(values map[string]json.RawMessage, prefix string) (bool, error) {
	masked := false
	for key, raw := range values {
		path := prefix + key
		if _, credential := statusCredentialItems[path]; credential {
			values[key] = json.RawMessage(statusCredentialMask)
			masked = true
			continue
		}
		leadsToCredential := false
		for name := range statusCredentialItems {
			if strings.HasPrefix(name, path+".") {
				leadsToCredential = true
				break
			}
		}
		if !leadsToCredential {
			continue
		}
		var child map[string]json.RawMessage
		if json.Unmarshal(raw, &child) != nil || child == nil {
			continue
		}
		changed, err := maskCredentialStatusItems(child, path+".")
		if err != nil {
			return false, err
		}
		if changed {
			encoded, err := json.Marshal(child)
			if err != nil {
				return false, fmt.Errorf("canonicalize declarative status items: %w", err)
			}
			values[key] = encoded
			masked = true
		}
	}
	return masked, nil
}

func canonicalStatusReport(data []byte) ([]byte, error) {
	if !json.Valid(data) {
		return nil, errors.New("declarative status report is not JSON")
	}
	var report map[string]json.RawMessage
	if err := json.Unmarshal(data, &report); err != nil || report == nil {
		return nil, errors.New("declarative status report must be a JSON object")
	}
	statusItems, found := report["StatusItems"]
	if !found {
		return nil, errors.New("declarative status report is missing StatusItems")
	}
	var statusItemValues map[string]json.RawMessage
	if err := json.Unmarshal(statusItems, &statusItemValues); err != nil || statusItemValues == nil {
		return nil, errors.New("declarative StatusItems must be a dictionary")
	}
	errorsValue, found := report["Errors"]
	if !found {
		return nil, errors.New("declarative status report is missing Errors")
	}
	// Always re-encode: the decoded map keeps one value per duplicate key, so
	// re-encoding is what drops an earlier duplicate that carried a credential.
	if _, err := maskCredentialStatusItems(statusItemValues, ""); err != nil {
		return nil, err
	}
	statusItems, err := json.Marshal(statusItemValues)
	if err != nil {
		return nil, fmt.Errorf("canonicalize declarative status items: %w", err)
	}
	report["StatusItems"] = statusItems
	var errorsValues []json.RawMessage
	if err := json.Unmarshal(errorsValue, &errorsValues); err != nil || errorsValues == nil {
		return nil, errors.New("declarative Errors must be an array")
	}
	for index, value := range errorsValues {
		if err := validateStatusError(value); err != nil {
			return nil, fmt.Errorf("validate declarative error %d: %w", index, err)
		}
	}
	if fullReport, found := report["FullReport"]; found {
		var value *bool
		if err := json.Unmarshal(fullReport, &value); err != nil || value == nil {
			return nil, errors.New("declarative FullReport must be a boolean")
		}
	}
	canonical, err := json.Marshal(report)
	if err != nil {
		return nil, fmt.Errorf("canonicalize declarative status report: %w", err)
	}
	return canonical, nil
}

func validateStatusError(raw json.RawMessage) error {
	var statusError map[string]json.RawMessage
	if err := json.Unmarshal(raw, &statusError); err != nil || statusError == nil {
		return errors.New("error must be a dictionary")
	}
	if err := validateRequiredJSONString(statusError, "StatusItem"); err != nil {
		return fmt.Errorf("invalid StatusItem: %w", err)
	}
	reasons, found := statusError["Reasons"]
	if !found {
		return nil
	}
	var values []json.RawMessage
	if err := json.Unmarshal(reasons, &values); err != nil || values == nil {
		return errors.New("reasons must be an array")
	}
	for index, value := range values {
		if err := validateStatusReason(value); err != nil {
			return fmt.Errorf("validate reason %d: %w", index, err)
		}
	}
	return nil
}

func validateStatusReason(raw json.RawMessage) error {
	var reason map[string]json.RawMessage
	if err := json.Unmarshal(raw, &reason); err != nil || reason == nil {
		return errors.New("reason must be a dictionary")
	}
	if err := validateRequiredJSONString(reason, "Code"); err != nil {
		return fmt.Errorf("invalid Code: %w", err)
	}
	if description, found := reason["Description"]; found {
		if err := validateJSONString(description); err != nil {
			return fmt.Errorf("invalid Description: %w", err)
		}
	}
	if details, found := reason["Details"]; found {
		var value map[string]json.RawMessage
		if err := json.Unmarshal(details, &value); err != nil || value == nil {
			return errors.New("invalid Details: must be a dictionary")
		}
	}
	return nil
}

func validateRequiredJSONString(values map[string]json.RawMessage, key string) error {
	value, found := values[key]
	if !found {
		return errors.New("is required")
	}
	return validateJSONString(value)
}

func validateJSONString(raw json.RawMessage) error {
	var value *string
	if err := json.Unmarshal(raw, &value); err != nil || value == nil {
		return errors.New("must be a string")
	}
	return nil
}

func parseDeclarationEndpoint(endpoint string) (string, string, error) {
	parts := strings.SplitN(endpoint, "/", 3)
	if len(parts) != 3 || parts[0] != "declaration" || parts[2] == "" {
		return "", "", fmt.Errorf("invalid declarative declaration endpoint %q", endpoint)
	}
	switch parts[1] {
	case "activation", "asset", "configuration", "management":
		return parts[1], parts[2], nil
	default:
		return "", "", fmt.Errorf("invalid declarative declaration type %q", parts[1])
	}
}

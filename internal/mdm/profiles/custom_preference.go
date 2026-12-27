package profiles

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/google/uuid"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/custompref"
)

// CustomPreferenceSaveRequest authors one third-party preference domain: a
// reverse-DNS domain and a typed dictionary given as a JSON object. Strings,
// booleans, arrays and objects map to their property-list namesakes; a number
// without a fraction or exponent is an integer and any other number is a real.
// Optional ValueTypes annotates selected string leaves as native dates or data.
type CustomPreferenceSaveRequest struct {
	EnrolmentID       string          `json:"enrolmentId"`
	DisplayName       string          `json:"displayName"`
	ProfileIdentifier string          `json:"profileIdentifier"`
	Domain            string          `json:"domain"`
	Values            json.RawMessage `json:"values"`
	ValueTypes        json.RawMessage `json:"valueTypes,omitempty"`
}

// CustomPreferenceSaveResponse is the persisted route intent. Acceptance does
// not establish device effect.
type CustomPreferenceSaveResponse struct {
	Domain     string   `json:"domain"`
	Assignment Delivery `json:"assignment"`
}

// typedPreferenceAdapter is implemented by the layer profile adapter to keep
// server-validated typed custom preferences on operations.create without
// broadening FromSettingsForm for raw uploads.
type typedPreferenceAdapter interface {
	UpsertCustomPreference(context.Context, auth.Session, string, []byte, string) (Delivery, error)
}

// SaveCustomPreference validates the authored domain and dictionary against the
// custompref limits, serialises them as an unsigned profile and hands the bytes
// to the typed intent path on operations.create. That path selects the
// imperative or declarative legacy-profile route and stores the profile as
// source raw_upload without broadening FromSettingsForm for raw file uploads.
func (service *Service) SaveCustomPreference(ctx context.Context, session auth.Session, request CustomPreferenceSaveRequest, idempotencyKey string) (CustomPreferenceSaveResponse, error) {
	if service == nil || service.store == nil || service.validator == nil || !canonicalid.Valid(request.EnrolmentID) || !adminapi.MDMIdempotencyKeyLongEnough(len(idempotencyKey)) {
		return CustomPreferenceSaveResponse{}, ErrInvalidDelivery
	}
	validator, err := customPreferenceValidator()
	if err != nil {
		return CustomPreferenceSaveResponse{}, fmt.Errorf("%w: %w", ErrInvalidProfile, err)
	}
	values, err := validator.ParseTypedJSON(request.Values, request.ValueTypes)
	if err != nil {
		return CustomPreferenceSaveResponse{}, fmt.Errorf("%w: %w", ErrInvalidProfile, err)
	}
	raw, err := validator.Build(custompref.Request{ProfileIdentifier: request.ProfileIdentifier, DisplayName: request.DisplayName, Domain: request.Domain, Values: values})
	if err != nil {
		return CustomPreferenceSaveResponse{}, fmt.Errorf("%w: %w", ErrInvalidProfile, err)
	}
	if err := validateRawUpload(service.validator, raw); err != nil {
		return CustomPreferenceSaveResponse{}, err
	}
	var delivery Delivery
	if service.layer != nil {
		if typed, ok := service.layer.(typedPreferenceAdapter); ok {
			delivery, err = typed.UpsertCustomPreference(ctx, session, request.EnrolmentID, raw, idempotencyKey)
		} else {
			delivery, err = service.layer.UpsertProfile(ctx, session, request.EnrolmentID, raw, "raw_upload", idempotencyKey, "", nil)
		}
	} else if pgStore, ok := service.store.(*PostgresStore); ok {
		commandUUID := uuid.NewString()
		payload, cmdErr := installProfileCommand(commandUUID, raw)
		if cmdErr != nil {
			return CustomPreferenceSaveResponse{}, ErrInvalidDelivery
		}
		delivery, err = pgStore.storeCustomPreference(ctx, session, service.validator, raw, request.EnrolmentID, commandUUID, payload, idempotencyKey)
	} else {
		delivery, err = service.Upload(ctx, session, request.EnrolmentID, raw, idempotencyKey)
	}
	if err != nil {
		return CustomPreferenceSaveResponse{}, err
	}
	return CustomPreferenceSaveResponse{Domain: request.Domain, Assignment: delivery}, nil
}

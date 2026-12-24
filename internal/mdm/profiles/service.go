package profiles

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/custompref"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/filevault"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/layering"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"github.com/micromdm/plist"
)

var (
	ErrInvalidDelivery = errors.New("invalid MDM profile delivery")
	ErrForbidden       = errors.New("MDM profile delivery is forbidden")
	ErrNotFound        = errors.New("MDM profile delivery target is not found")
	ErrConflict        = errors.New("MDM profile delivery conflicts with prior request")
)

// ProfileUUIDReusedCause is the public reason for reusing a targeted profile UUID with different bytes.
const ProfileUUIDReusedCause = "profile-uuid-reused"

// ProfileInvalidForTargetCause reports a profile that failed validation for the selected device.
const ProfileInvalidForTargetCause = "profile-invalid-for-target"

// ErrProfileUUIDReused is the conflict returned before storing a new claim.
var ErrProfileUUIDReused = profileUUIDReusedError{}

type profileUUIDReusedError struct{}

func (profileUUIDReusedError) Error() string { return ProfileUUIDReusedCause }
func (profileUUIDReusedError) Unwrap() error { return ErrConflict }

// ErrRefusedPayloadType identifies a raw-upload-only FileVault payload refusal.
type ErrRefusedPayloadType struct{ PayloadType string }

func (err *ErrRefusedPayloadType) Error() string { return "raw profile payload type is refused" }

// ErrDuplicateLayerClaim identifies the existing device assignment that already
// claims the same canonical setting and value as a raw profile upload.
type ErrDuplicateLayerClaim struct {
	Key      string
	Claimant layering.Source
}

func (*ErrDuplicateLayerClaim) Error() string        { return "identical device profile claim already exists" }
func (*ErrDuplicateLayerClaim) Is(target error) bool { return target == ErrConflict }

// Delivery is an operator-visible request and its command result projection.
// It does not claim a device-reported installed-profile fact.
type Delivery struct {
	ID                 string             `json:"id"`
	ProfileID          string             `json:"profileId"`
	ProfileIdentifier  string             `json:"profileIdentifier"`
	ProfileUUID        string             `json:"profileUuid"`
	DisplayName        string             `json:"displayName"`
	PayloadTypes       []string           `json:"payloadTypes"`
	CommandUUID        string             `json:"commandUuid"`
	Source             string             `json:"source"`
	RequestedAt        time.Time          `json:"requestedAt"`
	State              string             `json:"state,omitempty"`
	Status             string             `json:"status,omitempty"`
	SentAt             *time.Time         `json:"sentAt,omitempty"`
	DownloadAvailable  bool               `json:"downloadAvailable,omitempty"`
	DownloadEvidence   string             `json:"downloadEvidence,omitempty"`
	ResultReceivedAt   *time.Time         `json:"resultReceivedAt,omitempty"`
	AssignmentID       string             `json:"assignmentId,omitempty"`
	Generation         int64              `json:"generation,omitempty"`
	SelectedRoute      string             `json:"selectedRoute,omitempty"`
	TransitionState    string             `json:"transitionState,omitempty"`
	DeclarationID      string             `json:"declarationId,omitempty"`
	EffectiveProfileID string             `json:"effectiveProfileId,omitempty"`
	EffectiveRoute     string             `json:"effectiveRoute,omitempty"`
	DocumentID         string             `json:"documentId,omitempty"`
	LayerAssignmentID  string             `json:"layerAssignmentId,omitempty"`
	LayerRevision      int64              `json:"layerRevision,omitempty"`
	LayerConflict      *layering.Conflict `json:"layerConflict,omitempty"`
	RejectionReason    string             `json:"rejectionReason,omitempty"`
}

// An accepted assignment need not have created a delivery or command. Keep
// internal zero values convenient without publishing fabricated empty UUIDs.
func (delivery Delivery) MarshalJSON() ([]byte, error) {
	type projection Delivery
	var id, command *string
	if delivery.ID != "" {
		id = &delivery.ID
	}
	if delivery.CommandUUID != "" {
		command = &delivery.CommandUUID
	}
	if delivery.Source == "editor_filevault" && delivery.ProfileID == "" && delivery.ProfileUUID == "" && delivery.DocumentID != "" && delivery.LayerAssignmentID != "" {
		return json.Marshal(struct {
			projection
			ID          *string `json:"id"`
			CommandUUID *string `json:"commandUuid"`
			ProfileID   *string `json:"profileId"`
			ProfileUUID *string `json:"profileUuid"`
		}{projection: projection(delivery), ID: id, CommandUUID: command})
	}
	return json.Marshal(struct {
		projection
		ID          *string `json:"id"`
		CommandUUID *string `json:"commandUuid"`
	}{projection: projection(delivery), ID: id, CommandUUID: command})
}

// Removal is the operator-visible projection of one queued RemoveProfile
// command. It intentionally contains an identifier rather than profile bytes.
type Removal struct {
	EnrolmentID       string    `json:"enrolmentId"`
	PayloadIdentifier string    `json:"payloadIdentifier"`
	CommandUUID       string    `json:"commandUuid"`
	RequestedAt       time.Time `json:"requestedAt"`
	State             string    `json:"state"`
	LayerAssignmentID string    `json:"layerAssignmentId,omitempty"`
	LayerRevision     int64     `json:"layerRevision,omitempty"`
}

// LayerProfileAdapter owns the flag-on authoring transaction. The editor
// callback stores its document revision in that same transaction.
type LayerProfileAdapter interface {
	UpsertProfile(context.Context, auth.Session, string, []byte, string, string, string, func(pgx.Tx, Delivery, bool) error) (Delivery, error)
	ExcludeFileVault(context.Context, auth.Session, string, string, string, string, string, func(pgx.Tx, Delivery, bool) error) (Delivery, error)
	RetractProfile(context.Context, auth.Session, string, string, string) (Removal, bool, error)
	ListProfiles(context.Context, auth.Session, string) ([]Delivery, error)
}

// Store owns the transaction that persists the exact profile bytes, creates an
// InstallProfile command, and adds its delivery projection. It must recheck the
// supplied session's OperationsCreate authority in that same transaction.
type Store interface {
	Target(context.Context, auth.Session, string) (schema.Target, error)
	StoreAndEnqueue(context.Context, auth.Session, *Validator, []byte, string, string, []byte, string) (Delivery, error)
	RemoveAndEnqueue(context.Context, auth.Session, string, string, string, []byte, string) (Removal, error)
	ListForEnrolment(context.Context, auth.Session, string) ([]Delivery, error)
}

const maxPayloadIdentifierBytes = 1024

type Service struct {
	store     Store
	validator *Validator
	now       func() time.Time
	layer     LayerProfileAdapter
	// escrowKeys creates the first FileVault escrow epoch inside the first
	// FileVault editor save (r2.1 section 2.1). Nil keeps that save refused.
	escrowKeys *filevault.EscrowKeyService
}

// SetFileVaultEscrowKeys enables first-epoch creation by the FileVault editor.
func (service *Service) SetFileVaultEscrowKeys(keys *filevault.EscrowKeyService) {
	service.escrowKeys = keys
}

func (service *Service) SetLayerAdapter(adapter LayerProfileAdapter) {
	service.layer = adapter
}

func NewService(store Store, validator *Validator) (*Service, error) {
	if store == nil || validator == nil {
		return nil, ErrInvalidDelivery
	}
	return &Service{store: store, validator: validator, now: time.Now}, nil
}

func (service *Service) Upload(ctx context.Context, session auth.Session, enrolmentID string, raw []byte, idempotencyKey string) (Delivery, error) {
	if service == nil || service.store == nil || service.validator == nil || !canonicalUUID(enrolmentID) || !adminapi.MDMIdempotencyKeyLongEnough(len(idempotencyKey)) {
		return Delivery{}, ErrInvalidDelivery
	}
	if err := validateRawUpload(service.validator, raw); err != nil {
		return Delivery{}, err
	}
	if service.layer != nil {
		return service.layer.UpsertProfile(ctx, session, enrolmentID, raw, "raw_upload", idempotencyKey, "", nil)
	}
	commandUUID := uuid.NewString()
	payload, err := installProfileCommand(commandUUID, raw)
	if err != nil {
		return Delivery{}, ErrInvalidDelivery
	}
	return service.store.StoreAndEnqueue(ctx, session, service.validator, raw, enrolmentID, commandUUID, payload, idempotencyKey)
}

// RestoreUploadBackup uploads the exact bytes of one exported profile to an
// enrolment the operator chose, through the ordinary upload validation and
// authoring transaction. It is create-only: an assignment identity that already
// exists on the destination, current or retracted, is a conflict, never a
// replacement. The receipt reports evaluation, not installation.
func (service *Service) RestoreUploadBackup(ctx context.Context, session auth.Session, enrolmentID string, raw []byte, idempotencyKey string) (Delivery, error) {
	if service == nil || service.validator == nil || service.layer == nil || !canonicalUUID(enrolmentID) || !adminapi.MDMIdempotencyKeyLongEnough(len(idempotencyKey)) {
		return Delivery{}, ErrInvalidDelivery
	}
	if err := validateRawUpload(service.validator, raw); err != nil {
		return Delivery{}, err
	}
	return service.layer.UpsertProfile(ctx, session, enrolmentID, raw, "raw_upload", idempotencyKey, "restore-backup", func(_ pgx.Tx, delivery Delivery, replay bool) error {
		// The writer holds the device channel and assignment locks here.
		if !replay && delivery.LayerRevision != 1 {
			return ErrConflict
		}
		return nil
	})
}

// ErrRawCompiledPPPC identifies the server-owned PPPC profile at raw ingress.
var ErrRawCompiledPPPC = errors.New("server-compiled PPPC profile cannot be uploaded")

func validateRawUpload(validator *Validator, raw []byte) error {
	profile, err := validator.inspect(raw)
	if err != nil {
		return err
	}
	if profile.identifier == LayerPPPCProfileIdentifier {
		return ErrRawCompiledPPPC
	}
	for _, payloadType := range profile.payloadTypes {
		switch payloadType {
		case "com.apple.security.FDERecoveryKeyEscrow", "com.apple.security.FDERecoveryRedirect", "com.apple.MCX.FileVault2":
			return &ErrRefusedPayloadType{PayloadType: payloadType}
		}
	}
	if err := refusePatcherDomains(profile.payloads); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidProfile, err)
	}
	if !payloadEnabledTrue(profile.topLevel) {
		return &ErrPayloadEnabled{}
	}
	for _, payload := range profile.payloads {
		if payloadEnabledTrue(payload.value.dict) {
			continue
		}
		if custompref.IsGeneratedProfileType(payload.payloadType) {
			return &ErrPayloadEnabled{Payload: payload.payloadType}
		}
		return &ErrPayloadEnabled{}
	}
	return nil
}

func (service *Service) Remove(ctx context.Context, session auth.Session, enrolmentID, payloadIdentifier, idempotencyKey string) (Removal, error) {
	if service == nil || service.store == nil || !canonicalUUID(enrolmentID) || !validPayloadIdentifier(payloadIdentifier) || !adminapi.MDMIdempotencyKeyLongEnough(len(idempotencyKey)) {
		return Removal{}, ErrInvalidDelivery
	}
	if service.layer != nil {
		result, found, err := service.layer.RetractProfile(ctx, session, enrolmentID, payloadIdentifier, idempotencyKey)
		if err != nil || found {
			return result, err
		}
	}
	commandUUID := uuid.NewString()
	payload, err := removeProfileCommand(commandUUID, payloadIdentifier)
	if err != nil {
		return Removal{}, ErrInvalidDelivery
	}
	return service.store.RemoveAndEnqueue(ctx, session, enrolmentID, payloadIdentifier, commandUUID, payload, idempotencyKey)
}

func (service *Service) ListForEnrolment(ctx context.Context, session auth.Session, enrolmentID string) ([]Delivery, error) {
	if service == nil || service.store == nil || !canonicalUUID(enrolmentID) {
		return nil, ErrInvalidDelivery
	}
	direct, err := service.store.ListForEnrolment(ctx, session, enrolmentID)
	if err != nil || service.layer == nil {
		return direct, err
	}
	layer, err := service.layer.ListProfiles(ctx, session, enrolmentID)
	if err != nil {
		return nil, err
	}
	return append(direct, layer...), nil
}

func installProfileCommand(commandUUID string, raw []byte) ([]byte, error) {
	if !canonicalUUID(commandUUID) || len(raw) == 0 {
		return nil, ErrInvalidDelivery
	}
	encoded := base64.StdEncoding.EncodeToString(raw)
	return []byte(fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict><key>CommandUUID</key><string>%s</string><key>Command</key><dict><key>RequestType</key><string>InstallProfile</string><key>Payload</key><data>%s</data></dict></dict></plist>`, commandUUID, encoded)), nil
}

func removeProfileCommand(commandUUID, payloadIdentifier string) ([]byte, error) {
	if !canonicalUUID(commandUUID) || !validPayloadIdentifier(payloadIdentifier) {
		return nil, ErrInvalidDelivery
	}
	return plist.Marshal(map[string]any{
		"CommandUUID": commandUUID,
		"Command": map[string]any{
			"RequestType": "RemoveProfile",
			"Identifier":  payloadIdentifier,
		},
	})
}

func profileListCommand(commandUUID string) ([]byte, error) {
	if !canonicalUUID(commandUUID) {
		return nil, ErrInvalidDelivery
	}
	return plist.Marshal(map[string]any{
		"CommandUUID": commandUUID,
		"Command": map[string]any{
			"RequestType": "ProfileList",
			"ManagedOnly": false,
		},
	})
}

func validPayloadIdentifier(value string) bool {
	return value != "" && len(value) <= maxPayloadIdentifierBytes && utf8.ValidString(value) && !strings.ContainsRune(value, '\x00')
}

func canonicalUUID(value string) bool { return canonicalid.Valid(value) }

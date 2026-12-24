package profiles

import (
	"context"

	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
)

// SystemExtensionsEditorSchemaField exposes generated Apple metadata and the
// current server-resolved target availability. It is not save authorization.
type SystemExtensionsEditorSchemaField struct {
	schema.SystemExtensionsEditorDescriptorField
	Available bool   `json:"available"`
	Reason    string `json:"reason,omitempty"`
}

type SystemExtensionsEditorSchemaResponse struct {
	AppleRevision string                              `json:"appleRevision"`
	PayloadType   string                              `json:"payloadType"`
	Target        schema.Target                       `json:"target"`
	Fields        []SystemExtensionsEditorSchemaField `json:"fields"`
}

func (service *Service) SystemExtensionsEditorSchema(ctx context.Context, session auth.Session, enrolmentID string) (SystemExtensionsEditorSchemaResponse, error) {
	store, ok := service.store.(*PostgresStore)
	if !ok || !canonicalUUID(enrolmentID) {
		return SystemExtensionsEditorSchemaResponse{}, ErrInvalidDelivery
	}
	target, err := store.editorTarget(ctx, session, enrolmentID)
	if err != nil {
		return SystemExtensionsEditorSchemaResponse{}, err
	}
	return systemExtensionsEditorSchema(target), nil
}

func systemExtensionsEditorSchema(target schema.Target) SystemExtensionsEditorSchemaResponse {
	descriptor := schema.GeneratedSystemExtensionsEditorDescriptor
	response := SystemExtensionsEditorSchemaResponse{AppleRevision: descriptor.AppleRevision, PayloadType: descriptor.PayloadType, Target: target}
	for _, field := range descriptor.Fields {
		// Detach every mutable nested value: callers must not alter the pinned
		// process-wide descriptor while preparing JSON responses.
		field.Range = append([]string(nil), field.Range...)
		field.Support = cloneEditorSupport(field.Support)
		entry := SystemExtensionsEditorSchemaField{SystemExtensionsEditorDescriptorField: field, Available: true}
		if err := schema.ValidateKey(schema.FamilyProfile, descriptor.PayloadType, field.Path, target); err != nil {
			entry.Available, entry.Reason = false, err.Error()
		}
		response.Fields = append(response.Fields, entry)
	}
	return response
}

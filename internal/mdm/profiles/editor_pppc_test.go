package profiles

import (
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
)

func TestPPPCEditorSchemaDerivesGeneratedFields(t *testing.T) {
	t.Run("all mutable support fields", func(t *testing.T) {
		original := schema.GeneratedPPPCEditorDescriptor
		defer func() { schema.GeneratedPPPCEditorDescriptor = original }()
		field := original.Fields[0]
		field.Support = isolationSupportFixture()
		schema.GeneratedPPPCEditorDescriptor.Fields = []schema.PPPCEditorDescriptorField{field}
		assertSupportIsolation(t, field.Support, func() []schema.Support {
			return PPPCEditorSchema()[0].Support
		})
	})
	fields := PPPCEditorSchema()
	if len(fields) == 0 {
		t.Fatal("PPPC editor descriptor is empty")
	}
	found := false
	for _, field := range fields {
		if field.Path == "Services.SystemPolicyAllFiles.IdentityDict.Authorization" {
			found = true
			if len(field.Support) == 0 {
				t.Fatal("generated support missing")
			}
		}
	}
	if !found {
		t.Fatal("generated PPPC Authorization field missing")
	}
}

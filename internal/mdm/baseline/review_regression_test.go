package baseline

import (
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
)

func TestRepairMajor1AuthorizationFromServiceRange(t *testing.T) {
	m := current(t)
	saved := schema.GeneratedPPPCEditorDescriptor.Fields
	fields := append([]schema.PPPCEditorDescriptorField(nil), saved...)
	for i := range fields {
		if fields[i].Path == "Services.Camera" {
			fields[i].Help = "A profile cannot grant camera access; only Deny is honoured."
		}
	}
	schema.GeneratedPPPCEditorDescriptor.Fields = fields
	t.Cleanup(func() { schema.GeneratedPPPCEditorDescriptor.Fields = saved })
	b := bindingFor(m, TemplateLaptop, 7, syntheticValue)
	for i := range b.PPPC {
		b.PPPC[i].Service = "Camera"
	}
	if e := evaluate(t, m, b, validInputs(TemplateLaptop, 7)); e.Publishable() {
		t.Fatal("Camera Allow publishable once the help prose changes")
	}
}

func TestRepairMajor2ServicesHasOneSource(t *testing.T) {
	m := current(t)
	b := bindingFor(m, TemplateLaptop, 7, syntheticValue)
	raw := `<dict><key>Camera</key><array><dict><key>Authorization</key><string>Allow</string></dict></array></dict>`
	replaced := false
	for i := range b.Values {
		if b.Values[i].Row == "laptop/privacy-permissions" && b.Values[i].Placeholder == "<code-requirement>" {
			b.Values[i].Value, replaced = raw, true
		}
	}
	if !replaced {
		b.Values = append(b.Values, BoundValue{Row: "laptop/privacy-permissions", Placeholder: "<code-requirement>", Value: raw})
	}
	if e := evaluate(t, m, b, validInputs(TemplateLaptop, 7)); e.Publishable() {
		t.Fatal("raw Services plist granting Camera Allow is publishable")
	}
}

func TestRepairMajor3ExtensionIDIsNotTheContainingApp(t *testing.T) {
	m := current(t)
	b := bindingFor(m, TemplateLaptop, 7, syntheticValue)
	for i := range b.Values {
		if b.Values[i].Row == "laptop/system-extensions" && (b.Values[i].Placeholder == "<bundle-id>" || b.Values[i].Placeholder == "<extension-bundle-id>") {
			b.Values[i].Value = testBundle + ".networkextension"
		}
	}
	if e := evaluate(t, m, b, validInputs(TemplateLaptop, 7)); !e.Publishable() {
		t.Fatalf("containing app installed, distinct extension id refused: %v", e.Refusals())
	}
}

package authz

import (
	"go/ast"
	"go/parser"
	"go/token"
	"strconv"
	"testing"
)

// Every declared capability belongs to exactly one ordinary tier, except the
// two explicit non-role atoms: recovery scope and structural enrolment proof.
// S4 must additionally compare Grantable with the new SQL CHECK when it exists.
func TestCapabilityTierPartitionIsClosed(t *testing.T) {
	file, err := parser.ParseFile(token.NewFileSet(), "authz.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	tiers := []CapabilitySet{Grantable(), PresetOnly(), OwnerReserved()}
	declared := map[Capability]bool{}
	ast.Inspect(file, func(node ast.Node) bool {
		spec, ok := node.(*ast.ValueSpec)
		if !ok {
			return true
		}
		name, ok := spec.Type.(*ast.Ident)
		if !ok || name.Name != "Capability" {
			return true
		}
		for _, value := range spec.Values {
			literal, ok := value.(*ast.BasicLit)
			if !ok {
				t.Fatal("non-literal capability")
			}
			raw, e := strconv.Unquote(literal.Value)
			if e != nil {
				t.Fatal(e)
			}
			capability := Capability(raw)
			declared[capability] = true
			count := 0
			for _, tier := range tiers {
				if tier.Has(capability) {
					count++
				}
			}
			want := 1
			if capability == ManageAuthenticators || capability == ApproveDeviceEnrollment {
				want = 0
			}
			if count != want {
				t.Errorf("%s belongs to %d tiers, want %d", capability, count, want)
			}
		}
		return true
	})
	for _, tier := range tiers {
		for _, capability := range tier.Values() {
			if !declared[capability] || !ValidCapability(capability) {
				t.Errorf("tier contains undeclared %q", capability)
			}
		}
	}
	for _, capability := range Capabilities(Admin) {
		if Grantable().Has(capability) == PresetOnly().Has(capability) {
			t.Errorf("Admin %s must be exactly grantable or preset-only", capability)
		}
	}
	for _, capability := range PresetOnly().Values() {
		if !Preset(Admin).Has(capability) || !Preset(Owner).Has(capability) {
			t.Errorf("preset-only %s missing preset", capability)
		}
	}
	for _, capability := range OwnerReserved().Values() {
		if !Preset(Owner).Has(capability) || Preset(Admin).Has(capability) {
			t.Errorf("Owner-reserved %s preset mismatch", capability)
		}
	}
	for _, capability := range Grantable().Values() {
		if !Preset(Admin).Has(capability) || !Preset(Owner).Has(capability) {
			t.Errorf("grantable %s missing preset", capability)
		}
	}
	if values := OwnerAssigned().Values(); len(values) != 0 {
		t.Errorf("current ownerAssigned=%v, want empty", values)
	}
	for _, role := range []Role{Owner, Admin, Operator, Auditor} {
		if err := CheckImplications(Capabilities(role)); err != nil {
			t.Errorf("%s preset: %v", role, err)
		}
	}
	for capability, reads := range impliedReads {
		if CheckImplications([]Capability{capability}) == nil {
			t.Errorf("%s accepted without required read", capability)
		}
		if err := CheckImplications(append([]Capability{capability}, reads...)); err != nil {
			t.Errorf("%s with required read: %v", capability, err)
		}
	}
	for capability, reads := range GrantablePrerequisites() {
		if !Grantable().Has(capability) {
			t.Errorf("prerequisite owner %s is not grantable", capability)
		}
		for _, required := range reads {
			if !Grantable().Has(required) {
				t.Errorf("prerequisite %s for %s is not grantable", required, capability)
			}
		}
	}
}

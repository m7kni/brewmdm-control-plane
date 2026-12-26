package authz

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"regexp"
	"sort"
	"strings"
	"testing"
)

func TestAuthorityMatrixRolesAreClosed(t *testing.T) {
	want := []string{"admin", "auditor", "operator", "owner"}
	keys := make([]string, 0, len(capabilitiesByRole))
	for role := range capabilitiesByRole {
		keys = append(keys, string(role))
	}
	sort.Strings(keys)
	if strings.Join(keys, ",") != strings.Join(want, ",") {
		t.Fatalf("capability role keys = %v, want %v", keys, want)
	}

	file, err := parser.ParseFile(token.NewFileSet(), "authz.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	constants := map[string]string{}
	for _, decl := range file.Decls {
		gen, ok := decl.(*ast.GenDecl)
		if !ok || gen.Tok != token.CONST {
			continue
		}
		for _, spec := range gen.Specs {
			value := spec.(*ast.ValueSpec)
			typeName, ok := value.Type.(*ast.Ident)
			if !ok || typeName.Name != "Role" {
				continue
			}
			for i, name := range value.Names {
				literal, ok := value.Values[i].(*ast.BasicLit)
				if !ok || literal.Kind != token.STRING {
					t.Fatalf("role constant %s is not a string literal", name.Name)
				}
				constants[name.Name] = strings.Trim(literal.Value, "\"")
			}
		}
	}
	values := make([]string, 0, len(constants))
	for _, value := range constants {
		values = append(values, value)
	}
	sort.Strings(values)
	if strings.Join(values, ",") != strings.Join(want, ",") {
		t.Fatalf("Role constants = %v, want %v", values, want)
	}
	for _, role := range want {
		if !ValidRole(Role(role)) {
			t.Fatalf("ValidRole(%q) is false", role)
		}
	}
	for _, role := range []Role{"viewer", ""} {
		if ValidRole(role) {
			t.Fatalf("ValidRole(%q) is true", role)
		}
	}

	schema, err := os.ReadFile("../../db/schema/000000000020_auth.sql")
	if err != nil {
		t.Fatal(err)
	}
	check := regexp.MustCompile(`(?i)role\s+IN\s*\(([^)]*)\)`).FindSubmatch(schema)
	if len(check) != 2 {
		t.Fatal("users.role CHECK not found")
	}
	schemaRoles := []string{}
	for _, part := range strings.Split(string(check[1]), ",") {
		schemaRoles = append(schemaRoles, strings.Trim(strings.TrimSpace(part), "'"))
	}
	sort.Strings(schemaRoles)
	if strings.Join(schemaRoles, ",") != strings.Join(want, ",") {
		t.Fatalf("users.role CHECK = %v, want %v", schemaRoles, want)
	}
	assignments, err := os.ReadFile("../../db/schema/000000001788_access_assignments.sql")
	if err != nil {
		t.Fatal(err)
	}
	check = regexp.MustCompile(`(?is)CREATE TABLE access_assignments\s*\(.*?\brole\s+IN\s*\(([^)]*)\)`).FindSubmatch(assignments)
	if len(check) != 2 {
		t.Fatal("access_assignments.role CHECK not found")
	}
	var assignmentRoles []string
	for _, part := range strings.Split(string(check[1]), ",") {
		assignmentRoles = append(assignmentRoles, strings.Trim(strings.TrimSpace(part), "'"))
	}
	sort.Strings(assignmentRoles)
	if strings.Join(assignmentRoles, ",") != "admin,auditor,custom,operator,owner" {
		t.Fatalf("access_assignments.role CHECK = %v, want presets plus custom", assignmentRoles)
	}
	for _, role := range []struct {
		name       Role
		operations bool
		groups     bool
	}{
		{Owner, true, true}, {Admin, true, true}, {Operator, true, false}, {Auditor, false, false},
	} {
		if got := Allows(role.name, OperationsCreate); got != role.operations {
			t.Errorf("%s operations.create = %t, want %t", role.name, got, role.operations)
		}
		if got := Allows(role.name, DeviceGroupsManage); got != role.groups {
			t.Errorf("%s device-groups.manage = %t, want %t", role.name, got, role.groups)
		}
	}
}

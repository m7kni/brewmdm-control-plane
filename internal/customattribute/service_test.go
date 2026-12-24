package customattribute

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"

	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

func TestAttributeValuesRemainDataOnly(t *testing.T) {
	// This guards the architectural property, rather than merely a sample
	// value: the package that persists free text has no dependency on a
	// decision-making domain and exposes no decision-shaped method.
	source, err := os.ReadFile(filepath.Join("service.go"))
	if err != nil {
		t.Fatal(err)
	}
	file, err := parser.ParseFile(token.NewFileSet(), "service.go", source, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, imported := range file.Imports {
		path := strings.Trim(imported.Path.Value, `"`)
		if strings.Contains(path, "policy") || strings.Contains(path, "admission") || strings.Contains(path, "trust") {
			t.Fatalf("data-only package imports decision domain %q", path)
		}
	}
	for _, declaration := range file.Decls {
		function, ok := declaration.(*ast.FuncDecl)
		if !ok {
			continue
		}
		name := strings.ToLower(function.Name.Name)
		if strings.Contains(name, "policy") || strings.Contains(name, "admission") || strings.Contains(name, "trust") {
			t.Fatalf("data-only package declares decision method %q", function.Name.Name)
		}
	}
	for _, declaration := range file.Decls {
		function, ok := declaration.(*ast.FuncDecl)
		if !ok || function.Name.Name != "Report" {
			continue
		}
		var prohibited string
		ast.Inspect(function.Body, func(node ast.Node) bool {
			if identifier, ok := node.(*ast.Ident); ok && (strings.Contains(strings.ToLower(identifier.Name), "policy") || strings.Contains(strings.ToLower(identifier.Name), "admission") || strings.Contains(strings.ToLower(identifier.Name), "trust") || strings.Contains(strings.ToLower(identifier.Name), "authoriz")) {
				prohibited = identifier.Name
			}
			return true
		})
		if prohibited != "" {
			t.Fatalf("value ingestion reaches decision identifier %q", prohibited)
		}
	}
}

func TestDefinitionBoundsComeFromProtocol(t *testing.T) {
	if protocol.CustomAttributesV1MaximumDefinitions != 256 || protocol.CustomAttributesV1DefinitionNameUtf8Bytes != 128 || protocol.CustomAttributesV1StringValueUtf8Bytes != 16384 {
		t.Fatal("unexpected custom attribute protocol limits")
	}
}

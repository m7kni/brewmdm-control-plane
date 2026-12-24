package update

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
)

func TestEndpointUpdateServerHasVerificationButNoSigningAuthority(t *testing.T) {
	t.Parallel()

	constructor := reflect.TypeOf(NewService)
	wantInputs := []reflect.Type{
		reflect.TypeOf((*pgxpool.Pool)(nil)),
		reflect.TypeOf((*audit.Appender)(nil)).Elem(),
		reflect.TypeOf(ManifestVerifier(nil)),
		reflect.TypeOf(RollbackVerifier(nil)),
	}
	if constructor.NumIn() != len(wantInputs) || constructor.NumOut() != 1 || constructor.Out(0) != reflect.TypeOf((*Service)(nil)) {
		t.Fatalf("NewService has an unexpected authority-bearing shape: %v", constructor)
	}
	for index, want := range wantInputs {
		if got := constructor.In(index); got != want {
			t.Fatalf("NewService input %d = %v, want %v", index, got, want)
		}
	}

	service := reflect.TypeOf(Service{})
	wantFields := []string{"pool", "appender", "verify", "verifyRollback", "limits", "pageItems"}
	if service.NumField() != len(wantFields) {
		t.Fatalf("Service fields = %d, want verification-only shape %v", service.NumField(), wantFields)
	}
	for index, want := range wantFields {
		if got := service.Field(index).Name; got != want {
			t.Fatalf("Service field %d = %q, want %q", index, got, want)
		}
	}

	forbiddenImports := map[string]bool{
		"crypto/ed25519": true,
		"crypto/rsa":     true,
		"crypto/x509":    true,
	}
	inspectEndpointUpdateSource(t, ".", func(path string, file *ast.File) {
		for _, imported := range file.Imports {
			name, err := strconv.Unquote(imported.Path.Value)
			if err != nil {
				t.Fatalf("decode import in %s: %v", path, err)
			}
			if forbiddenImports[name] {
				t.Fatalf("endpoint-update runtime imports signing/private-key package %q in %s", name, path)
			}
		}
		ast.Inspect(file, func(node ast.Node) bool {
			selector, ok := node.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			switch selector.Sel.Name {
			case "Sign", "SignASN1", "ParseECPrivateKey", "ParsePKCS8PrivateKey", "ParsePKCS1PrivateKey":
				t.Fatalf("endpoint-update runtime reaches signing/private-key primitive %q in %s", selector.Sel.Name, path)
			}
			return true
		})
	})

	for _, directory := range []string{"../config", "../../cmd/brewmdmd"} {
		inspectEndpointUpdateSource(t, directory, func(path string, file *ast.File) {
			ast.Inspect(file, func(node ast.Node) bool {
				literal, ok := node.(*ast.BasicLit)
				if !ok || literal.Kind != token.STRING {
					return true
				}
				value, err := strconv.Unquote(literal.Value)
				if err != nil {
					t.Fatalf("decode string in %s: %v", path, err)
				}
				upper := strings.ToUpper(value)
				// The package root provides custody of opaque package bytes, not
				// signing keys or signing material. Every other endpoint-update
				// configuration literal remains prohibited.
				if (strings.Contains(upper, "BREWMDM_ENDPOINT_UPDATE") && !strings.Contains(upper, "BREWMDM_ENDPOINT_UPDATE_PACKAGE_ROOT")) || strings.Contains(upper, "BREWMDM_ROLLBACK_PRIVATE") || strings.Contains(upper, "BREWMDM_MANIFEST_SIGNING") {
					t.Fatalf("server configuration exposes endpoint-update signing material in %s", path)
				}
				return true
			})
		})
	}
}

func inspectEndpointUpdateSource(t *testing.T, directory string, inspect func(string, *ast.File)) {
	t.Helper()
	entries, err := os.ReadDir(directory)
	if err != nil {
		t.Fatalf("read %s: %v", directory, err)
	}
	files := token.NewFileSet()
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".go") || strings.HasSuffix(entry.Name(), "_test.go") {
			continue
		}
		path := filepath.Join(directory, entry.Name())
		file, err := parser.ParseFile(files, path, nil, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", path, err)
		}
		inspect(path, file)
	}
}
